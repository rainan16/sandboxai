package policy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/rainan16/sandboxai/internal/gitpush"
)

// G28: host git trusts more files in a repo than srt protects (the top
// .git/config and .git/hooks). Each makes the next host `git status` (the
// user, an editor, a shell prompt) run what the agent wrote:
//   - A: .git/commondir names a folder whose config git reads;
//   - B: a submodule's git dir (.git/modules/<sub>): its config and hooks;
//   - C: a gitlink in the index plus a planted <path>/.git.
// .git cannot be denied whole (commits need the index, objects, refs), so on
// every platform: GitDenyWrite blocks what exists at the start (a missing
// path is /dev/null inside on Linux, and an empty commondir breaks host git),
// and GitSnapshot/Changed report the rest right after the run: a new
// commondir, a submodule's config (`git submodule update` rewrites
// core.worktree there, so it stays writable) and gitlinks.

// gitDirFiles: the files in a git dir, beyond config and hooks, that make
// git run commands or read config or objects from elsewhere. info: exclude
// can hide planted files, attributes pick filters; remotes and branches are
// old-style remote definitions.
var gitDirFiles = []string{"commondir", "config.worktree", "info", "remotes", "branches",
	"objects/info/alternates", "objects/info/http-alternates"}

// gitTrusted: the trusted paths of the git dir gd, existing or not: its
// gitDirFiles, its linked worktrees' commondir and config.worktree, and for
// each submodule git dir also config and hooks (srt protects those only at
// the top).
func gitTrusted(gd string) []string {
	out := under(gd, gitDirFiles...)
	worktrees, _ := filepath.Glob(filepath.Join(gd, "worktrees", "*"))
	for _, w := range worktrees {
		out = append(out, under(w, "commondir", "config.worktree")...)
	}
	for _, m := range moduleGitDirs(gd) {
		out = append(out, under(m, "config", "hooks")...)
		out = append(out, gitTrusted(m)...)
	}
	return out
}

// GitDenyWrite: the trusted paths of workdir's own .git that exist (G28),
// except submodule configs and paths with glob characters (a submodule name
// can hold them; srt would expand them; the after-run check still covers
// them). A .git file (linked worktree, submodule checkout) is denied whole,
// like srt does on Linux.
func GitDenyWrite(workdir string) []string {
	gd := filepath.Join(workdir, ".git")
	fi, err := os.Lstat(gd)
	switch {
	case err != nil:
		return nil
	case fi.Mode().IsRegular():
		return []string{gd}
	case !fi.IsDir():
		return nil
	}
	var out []string
	for _, p := range gitTrusted(gd) {
		if _, err := os.Lstat(p); err == nil && filepath.Base(p) != "config" && !hasWildcard(p) {
			out = append(out, p)
		}
	}
	return out
}

// under joins each name to dir.
func under(dir string, names ...string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = filepath.Join(dir, filepath.FromSlash(n))
	}
	return out
}

// moduleGitDirs: the submodule git dirs in gd/modules, not nested ones (a
// name can hold slashes, so a folder that is no git dir is searched
// further). Links are not followed.
func moduleGitDirs(gd string) []string {
	var out []string
	_ = filepath.WalkDir(filepath.Join(gd, "modules"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() || !isGitDir(p) {
			return nil
		}
		out = append(out, p)
		return fs.SkipDir
	})
	return out
}

// isGitDir: a folder git takes for a repository: HEAD, and objects or a
// commondir naming where they are.
func isGitDir(p string) bool {
	head, err := os.Lstat(filepath.Join(p, "HEAD"))
	if err != nil || !head.Mode().IsRegular() {
		return false
	}
	_, err = os.Lstat(filepath.Join(p, "commondir"))
	return err == nil || isDir(filepath.Join(p, "objects"))
}

func isDir(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.IsDir()
}

// GitState records the trusted files of the workdir's repo, plus for each
// gitlink in the index its <path>/.git and the git dir it names. Taken right
// before the run and again after it; Changed names what is new or different.
type GitState struct {
	dotGit  string            // workdir/.git: "dir", a .git file's state, or "" (none)
	files   map[string]string // path -> fileState
	listed  bool              // the index was listed (gitlinks checked)
	skipped bool              // not listed: commondir, or .git changed (both reported)
}

// GitSnapshot reads the state of the workdir's repo before the run.
func GitSnapshot(workdir string) GitState { return snapshot(workdir, true) }

// snapshot reads the state of the workdir's repo. A .git file or a repo
// root above the workdir is outside the agent's reach, so then only the
// gitlinks below the workdir are checked. Host git runs only to list the
// index (gitlinks), only when runGit, and never while the main repo has a
// commondir.
func snapshot(workdir string, runGit bool) GitState {
	s := GitState{files: map[string]string{}}
	gd := filepath.Join(workdir, ".git")
	own := isDir(gd)
	s.dotGit = dotGitState(gd)
	if !runGit {
		s.skipped = true
	}
	if own {
		s.add(gitTrusted(gd)...)
		if _, ok := s.files[filepath.Join(gd, "commondir")]; ok {
			s.skipped = true // it may hold the agent's config: no git runs
		}
	} else {
		s.add(gd)
	}
	if s.skipped {
		return s
	}
	paths, err := gitlinks(workdir, own)
	if err != nil {
		return s
	}
	s.listed = true
	for _, p := range paths {
		gitDir := filepath.Join(workdir, filepath.FromSlash(p), ".git")
		if !isDir(gitDir) {
			s.add(gitDir)
			// The folder it names, when the agent could have written it.
			if gitDir = gitFileTarget(gitDir); gitDir == "" || !Within(gitDir, workdir) || !isDir(gitDir) {
				continue
			}
		}
		s.add(under(gitDir, "config", "hooks")...)
		s.add(gitTrusted(gitDir)...)
	}
	return s
}

// add records each file at or below the given paths (hook samples skipped:
// git never runs them). Links are recorded, not followed.
func (s GitState) add(paths ...string) {
	for _, root := range paths {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && !strings.HasSuffix(p, ".sample") {
				s.files[p] = fileState(p)
			}
			return nil
		})
	}
}

// fileState: a regular file's content (size and time when large), otherwise
// its type and link target. Only regular files are read: a FIFO the agent
// left would block.
func fileState(p string) string {
	fi, err := os.Lstat(p)
	if err != nil {
		return "unreadable"
	}
	if !fi.Mode().IsRegular() {
		t, _ := os.Readlink(p)
		return fi.Mode().String() + " " + t
	}
	if fi.Size() > 1<<20 {
		return fmt.Sprint("large ", fi.Size(), " ", fi.ModTime().UnixNano())
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "unreadable"
	}
	return string(b)
}

// Changed reads the state again after the run and names the files that are
// new or different, sorted (a removed one makes host git run nothing). A
// workdir/.git made or changed during the run is named itself (its config
// is the agent's), and host git does not run on it. A new linked worktree's
// commondir that names the main repo (`git worktree add` inside) is no
// redirect. unchecked: the index was listed before but not after, so its
// gitlinks went unchecked.
func (s GitState) Changed(workdir string) (changed []string, unchecked bool) {
	gd := filepath.Join(workdir, ".git")
	after := snapshot(workdir, s.dotGit == dotGitState(gd))
	var out []string
	if after.dotGit != s.dotGit && after.dotGit != "" {
		out = append(out, gd)
	}
	for p, v := range after.files {
		old, ok := s.files[p]
		if ok && old == v {
			continue
		}
		if !ok && isNewWorktree(gd, p, v) {
			continue
		}
		out = append(out, p)
	}
	slices.Sort(out)
	return slices.Compact(out), s.listed && !after.listed && !after.skipped
}

// isNewWorktree: p is the commondir `git worktree add` writes (gd/worktrees/
// <n>/commondir = "../..", <n> and worktrees real folders). Through a link,
// "../.." would resolve to wherever the agent pointed it.
func isNewWorktree(gd, p, state string) bool {
	wt := filepath.Dir(p)
	return state == "../..\n" && filepath.Base(p) == "commondir" &&
		filepath.Dir(wt) == filepath.Join(gd, "worktrees") && isDir(wt) && isDir(filepath.Dir(wt))
}

// gitlinks lists the index entries of mode 160000 (submodules) below
// workdir, slash-separated, relative to it. own: workdir/.git is the repo's
// folder (its index must be a regular file: a FIFO would block, a link could
// point anywhere); otherwise git finds the repo itself (a .git file or a
// root above, both outside the agent's reach). core.fsmonitor is off
// (command-line config beats the repo's), with a time limit.
func gitlinks(workdir string, own bool) ([]string, error) {
	if _, err := exec.LookPath("git"); err != nil {
		return nil, err
	}
	args := []string{"-c", "core.fsmonitor=false", "ls-files", "--stage", "-z"}
	if own {
		gd := filepath.Join(workdir, ".git")
		if fi, err := os.Lstat(filepath.Join(gd, "index")); err == nil && !fi.Mode().IsRegular() {
			return nil, errors.New(".git/index is not a regular file")
		}
		args = append([]string{"--git-dir=" + gd, "--work-tree=" + workdir}, args...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = workdir
	cmd.Env = append(gitpush.CleanEnv(), "GIT_OPTIONAL_LOCKS=0")
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, e := range bytes.Split(out, []byte{0}) {
		// "<mode> <hash> <stage>\t<path>"
		meta, path, ok := bytes.Cut(e, []byte{'\t'})
		if ok && bytes.HasPrefix(meta, []byte("160000 ")) {
			paths = append(paths, string(path))
		}
	}
	return paths, nil
}

// dotGitState: "dir" for a .git folder, a .git file's state, "" for none.
func dotGitState(gd string) string {
	if isDir(gd) {
		return "dir"
	}
	if _, err := os.Lstat(gd); err != nil {
		return ""
	}
	return fileState(gd)
}

// gitFileTarget: the folder a .git file names ("gitdir: PATH", relative to
// the file's folder), or "". Only a small regular file is read (a FIFO
// blocks, a huge one fills memory).
func gitFileTarget(dotGit string) string {
	if fi, err := os.Lstat(dotGit); err != nil || !fi.Mode().IsRegular() || fi.Size() > 4096 {
		return ""
	}
	b, err := os.ReadFile(dotGit)
	if err != nil || len(b) > 4096 {
		return ""
	}
	line, _, _ := strings.Cut(string(b), "\n")
	t, ok := strings.CutPrefix(strings.TrimSpace(line), "gitdir:")
	if !ok {
		return ""
	}
	t = strings.TrimSpace(t)
	if !filepath.IsAbs(t) {
		t = filepath.Join(filepath.Dir(dotGit), t)
	}
	return filepath.Clean(t)
}
