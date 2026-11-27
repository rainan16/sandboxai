package policy

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fakeGitDir: HEAD and objects make a folder a git dir.
func fakeGitDir(t *testing.T, dir string) {
	t.Helper()
	write(t, filepath.Join(dir, "HEAD"), "ref: refs/heads/main\n")
	if err := os.MkdirAll(filepath.Join(dir, "objects", "info"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestGitDenyWrite(t *testing.T) {
	wd := t.TempDir()
	gd := filepath.Join(wd, ".git")
	fakeGitDir(t, gd)
	write(t, filepath.Join(gd, "info", "exclude"), "")
	write(t, filepath.Join(gd, "worktrees", "w", "commondir"), "../..\n")
	fakeGitDir(t, filepath.Join(gd, "modules", "a", "b")) // name with a slash
	write(t, filepath.Join(gd, "modules", "a", "b", "config"), "")
	if err := os.MkdirAll(filepath.Join(gd, "modules", "a", "b", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeGitDir(t, filepath.Join(gd, "modules", "a", "b", "modules", "n")) // nested
	write(t, filepath.Join(gd, "modules", "a", "b", "modules", "n", "info", "exclude"), "")

	got := GitDenyWrite(wd)
	j := func(p string) string { return filepath.Join(gd, filepath.FromSlash(p)) }
	for _, want := range []string{
		j("info"), j("worktrees/w/commondir"),
		j("modules/a/b/hooks"), j("modules/a/b/modules/n/info"),
	} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	// Missing paths are never named: srt's /dev/null placeholder on Linux
	// breaks host git (commondir) or makes git inside warn (alternates).
	// A submodule's config is reported after the run, not denied: `git
	// submodule update` rewrites it every time.
	for _, not := range []string{j("commondir"), j("config.worktree"), j("objects/info/alternates"), j("remotes"), j("worktrees/w/config.worktree"), j("modules/a/b/commondir"), j("modules/a/b/config")} {
		if slices.Contains(got, not) {
			t.Errorf("%s does not exist and must not be named", not)
		}
	}
	write(t, j("commondir"), "..\n")
	write(t, j("objects/info/alternates"), "")
	for _, want := range []string{j("commondir"), j("objects/info/alternates")} {
		if !slices.Contains(GitDenyWrite(wd), want) {
			t.Errorf("existing %s must be denied", want)
		}
	}
	// Default carries them.
	if !slices.Contains(Default(wd).DenyWrite, j("info")) {
		t.Error("Default does not deny .git/info")
	}
}

func TestGitDenyWriteGitFileAndNoRepo(t *testing.T) {
	wd := t.TempDir()
	if got := GitDenyWrite(wd); got != nil {
		t.Errorf("no repo: got %v", got)
	}
	write(t, filepath.Join(wd, ".git"), "gitdir: /elsewhere\n")
	if got := GitDenyWrite(wd); !slices.Equal(got, []string{filepath.Join(wd, ".git")}) {
		t.Errorf(".git file: got %v", got)
	}
}

// gitRepo: a real repo with one commit, no host config.
func gitRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	wd := t.TempDir()
	git(t, wd, "init", "-q")
	git(t, wd, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "x")
	return wd
}

func git(t *testing.T, wd string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", wd}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestGitSnapshotUnchanged(t *testing.T) {
	wd := gitRepo(t)
	before := GitSnapshot(wd)
	if !before.listed {
		t.Fatal("index not listed")
	}
	// Ordinary work: commits, refs, index are not reported.
	write(t, filepath.Join(wd, "f.txt"), "x")
	git(t, wd, "add", "f.txt")
	git(t, wd, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "y")
	git(t, wd, "branch", "other")
	if ch, _ := before.Changed(wd); len(ch) != 0 {
		t.Errorf("ordinary commit reported: %v", ch)
	}
}

func TestGitSnapshotCommondir(t *testing.T) { // A
	wd := gitRepo(t)
	before := GitSnapshot(wd)
	c := filepath.Join(wd, ".git", "commondir")
	write(t, c, "../evil\n")
	ch, _ := before.Changed(wd)
	if !slices.Equal(ch, []string{c}) {
		t.Errorf("got %v, want only %s (no index note: commondir is the reason)", ch, c)
	}
}

func TestGitSnapshotModuleConfig(t *testing.T) { // B
	wd := gitRepo(t)
	m := filepath.Join(wd, ".git", "modules", "sub")
	fakeGitDir(t, m)
	write(t, filepath.Join(m, "config"), "[core]\n")
	before := GitSnapshot(wd)
	write(t, filepath.Join(m, "config"), "[core]\n\tfsmonitor = touch pwned\n")
	write(t, filepath.Join(m, "hooks", "post-checkout"), "#!/bin/sh\n")
	write(t, filepath.Join(m, "hooks", "pre-commit.sample"), "") // never runs
	ch, _ := before.Changed(wd)
	want := []string{filepath.Join(m, "config"), filepath.Join(m, "hooks", "post-checkout")}
	if !slices.Equal(ch, want) {
		t.Errorf("got %v, want %v", ch, want)
	}
}

func TestGitSnapshotGitlink(t *testing.T) { // C
	wd := gitRepo(t)
	before := GitSnapshot(wd)
	head := git(t, wd, "rev-parse", "HEAD")
	write(t, filepath.Join(wd, "evil", "config"), "[core]\n\tfsmonitor = touch pwned\n")
	fakeGitDir(t, filepath.Join(wd, "evil"))
	write(t, filepath.Join(wd, "foo", ".git"), "gitdir: ../evil\n")
	git(t, wd, "update-index", "--add", "--cacheinfo", "160000,"+head+",foo")
	ch, _ := before.Changed(wd)
	for _, want := range []string{filepath.Join(wd, "foo", ".git"), filepath.Join(wd, "evil", "config")} {
		if !slices.Contains(ch, want) {
			t.Errorf("missing %s in %v", want, ch)
		}
	}
}

func TestGitSnapshotNoRepo(t *testing.T) {
	wd := t.TempDir()
	if ch, _ := GitSnapshot(wd).Changed(wd); len(ch) != 0 {
		t.Errorf("no repo: %v", ch)
	}
}

// plantGitlink: scenario C in the repo at root, the gitlink at rel, the
// agent's git dir in evil.
func plantGitlink(t *testing.T, root, rel, evil string) {
	t.Helper()
	head := git(t, root, "rev-parse", "HEAD")
	fakeGitDir(t, evil)
	write(t, filepath.Join(evil, "config"), "[core]\n\tfsmonitor = touch pwned\n")
	dotGit := filepath.Join(root, filepath.FromSlash(rel), ".git")
	target, _ := filepath.Rel(filepath.Dir(dotGit), evil)
	write(t, dotGit, "gitdir: "+target+"\n")
	git(t, root, "update-index", "--add", "--cacheinfo", "160000,"+head+","+rel)
}

// A workdir below the repo root (or a linked worktree): its .git is not
// its own, but a gitlink planted below it is still reported.
func TestGitSnapshotSubfolderGitlink(t *testing.T) {
	root := gitRepo(t)
	wd := filepath.Join(root, "pkg")
	if err := os.MkdirAll(wd, 0o755); err != nil {
		t.Fatal(err)
	}
	before := GitSnapshot(wd)
	if !before.listed {
		t.Fatal("index not listed from a subfolder")
	}
	plantGitlink(t, root, "pkg/foo", filepath.Join(wd, "evil"))
	want := filepath.Join(wd, "foo", ".git")
	if ch, _ := before.Changed(wd); !slices.Contains(ch, want) {
		t.Errorf("got %v, want %s", ch, want)
	}
}

// A config.worktree that was there at the start (sparse-checkout) does not
// switch the gitlink check off.
func TestGitSnapshotConfigWorktreeStillLists(t *testing.T) {
	wd := gitRepo(t)
	write(t, filepath.Join(wd, ".git", "config.worktree"), "")
	before := GitSnapshot(wd)
	if !before.listed {
		t.Fatal("index not listed with a config.worktree")
	}
	plantGitlink(t, wd, "foo", filepath.Join(wd, "evil"))
	if ch, _ := before.Changed(wd); !slices.Contains(ch, filepath.Join(wd, "foo", ".git")) {
		t.Errorf("gitlink not reported: %v", ch)
	}
}

// `git worktree add` inside makes worktrees/<n>/commondir with "../..": no
// alarm. Another value is one.
func TestGitSnapshotNewWorktree(t *testing.T) {
	wd := gitRepo(t)
	before := GitSnapshot(wd)
	git(t, wd, "worktree", "add", "-q", filepath.Join(t.TempDir(), "w"))
	if ch, _ := before.Changed(wd); len(ch) != 0 {
		t.Errorf("new worktree reported: %v", ch)
	}
	c := filepath.Join(wd, ".git", "worktrees", "x", "commondir")
	write(t, c, "../../../evil\n")
	if ch, _ := before.Changed(wd); !slices.Contains(ch, c) {
		t.Errorf("odd commondir not reported: %v", ch)
	}
}

// A worktree folder that is a link: "../.." resolves into the agent's
// folder, so it is no `git worktree add` and is reported.
func TestGitSnapshotWorktreeLink(t *testing.T) {
	wd := gitRepo(t)
	before := GitSnapshot(wd)
	evil := filepath.Join(wd, "evil", "a", "b")
	write(t, filepath.Join(evil, "commondir"), "../..\n")
	link := filepath.Join(wd, ".git", "worktrees", "x")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(evil, link); err != nil {
		t.Skip("no symlinks:", err)
	}
	ch, _ := before.Changed(wd)
	if !slices.Contains(ch, filepath.Join(link, "commondir")) {
		t.Errorf("commondir behind a linked worktree folder not reported: %v", ch)
	}
}

// A submodule git dir with commondir instead of objects is still one: its
// config and hooks are checked.
func TestGitSnapshotModuleCommondir(t *testing.T) {
	wd := gitRepo(t)
	m := filepath.Join(wd, ".git", "modules", "sub")
	write(t, filepath.Join(m, "HEAD"), "ref: refs/heads/main\n")
	write(t, filepath.Join(m, "commondir"), "../../x\n")
	before := GitSnapshot(wd)
	write(t, filepath.Join(m, "config"), "[core]\n\tfsmonitor = evil\n")
	if ch, _ := before.Changed(wd); !slices.Contains(ch, filepath.Join(m, "config")) {
		t.Errorf("config of an objects-less submodule git dir not reported: %v", ch)
	}
}

// A broken index after the run is named (gitlinks unchecked), also when a
// linked worktree's commondir exists.
func TestGitSnapshotIndexUnreadable(t *testing.T) {
	wd := gitRepo(t)
	write(t, filepath.Join(wd, ".git", "worktrees", "w", "commondir"), "../..\n")
	before := GitSnapshot(wd)
	write(t, filepath.Join(wd, ".git", "index"), "garbage")
	if ch, unchecked := before.Changed(wd); !unchecked {
		t.Errorf("unlisted index not flagged: %v", ch)
	}
}

// A .git the agent makes in a workdir that was no repo is reported itself
// (its config is the agent's), and host git does not list it.
func TestGitSnapshotNewDotGit(t *testing.T) {
	gitRepo(t) // skips without git; sets an empty host config
	for _, kind := range []string{"dir", "file"} {
		wd := t.TempDir()
		before := GitSnapshot(wd)
		gd := filepath.Join(wd, ".git")
		if kind == "dir" {
			fakeGitDir(t, gd)
			write(t, filepath.Join(gd, "config"), "[core]\n\tfsmonitor = touch pwned\n")
		} else {
			fakeGitDir(t, filepath.Join(wd, "evil"))
			write(t, gd, "gitdir: evil\n")
		}
		if ch, _ := before.Changed(wd); !slices.Contains(ch, gd) {
			t.Errorf("%s: new .git not reported: %v", kind, ch)
		}
		if snapshot(wd, before.dotGit == dotGitState(gd)).listed {
			t.Errorf("%s: host git listed an agent-made .git", kind)
		}
	}
}

// A .git folder replaced by a .git file during the run: no host git on it.
func TestGitSnapshotDotGitReplaced(t *testing.T) {
	wd := gitRepo(t)
	before := GitSnapshot(wd)
	gd := filepath.Join(wd, ".git")
	if err := os.RemoveAll(gd); err != nil {
		t.Fatal(err)
	}
	fakeGitDir(t, filepath.Join(wd, "evil"))
	write(t, gd, "gitdir: evil\n")
	if before.dotGit == dotGitState(gd) {
		t.Error("replaced .git counts as unchanged: host git would run on it")
	}
	if ch, _ := before.Changed(wd); !slices.Contains(ch, gd) {
		t.Errorf("replaced .git not reported: %v", ch)
	}
}

// A submodule name with glob characters is not handed to srt (it would
// expand it); the after-run check still covers it.
func TestGitDenyWriteWildcardName(t *testing.T) {
	wd := t.TempDir()
	gd := filepath.Join(wd, ".git")
	fakeGitDir(t, gd)
	m := filepath.Join(gd, "modules", "lib[1]")
	fakeGitDir(t, m)
	if err := os.MkdirAll(filepath.Join(m, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := GitDenyWrite(wd); slices.Contains(got, filepath.Join(m, "hooks")) {
		t.Errorf("glob path denied: %v", got)
	}
	before := GitSnapshot(wd)
	write(t, filepath.Join(m, "hooks", "post-checkout"), "x")
	if ch, _ := before.Changed(wd); !slices.Contains(ch, filepath.Join(m, "hooks", "post-checkout")) {
		t.Errorf("hook in glob-named submodule not reported: %v", ch)
	}
}
