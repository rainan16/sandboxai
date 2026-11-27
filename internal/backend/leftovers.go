package backend

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// Leftovers (F57): on Linux bubblewrap makes an empty read-only file on the
// host for each missing deny-write path; srt removes them when it exits
// normally or on SIGTERM. A srt killed hard leaves them, and the agent outside
// reads them. Run sweeps them after srt exits; `sandboxai doctor` finds those
// a killed sandboxai left.

// missingPaths returns, for each deny-write path that does not exist yet,
// its first missing component: srt binds there, with an empty file or (for
// a folder that holds more deny paths, e.g. a missing .claude) an empty
// folder it creates on the host. Patterns are
// skipped (srt matches them against existing files only, G8; ours use
// `**`, and a literal `[` or `?` that srt read as a pattern gets no file).
func missingPaths(paths []string) []string {
	var out []string
	paths = slices.Clone(paths)
	slices.Sort(paths)
	for _, p := range slices.Compact(paths) {
		if strings.Contains(p, "*") {
			continue
		}
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			continue
		}
		for {
			parent := filepath.Dir(p)
			if _, err := os.Lstat(parent); !errors.Is(err, fs.ErrNotExist) || parent == p {
				break
			}
			p = parent
		}
		out = append(out, p)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// isEmptyDir: a folder (not a link) with nothing in it.
func isEmptyDir(path string) bool {
	if fi, err := os.Lstat(path); err != nil || !fi.IsDir() {
		return false
	}
	entries, err := os.ReadDir(path)
	return err == nil && len(entries) == 0
}

// SrtCwdDeny: the deny-write paths srt adds in its working folder on Linux
// (linuxGetCwdMandatoryDenyPaths and DANGEROUS_FILES in srt's
// sandbox-utils.js, pinned SrtVersion); a missing one gets a mount-point file
// like ours. Recheck on a srt bump.
func SrtCwdDeny(workdir string) []string {
	names := []string{".gitconfig", ".gitmodules", ".bashrc", ".bash_profile", ".zshrc", ".zprofile", ".profile", ".ripgreprc", ".mcp.json",
		".vscode", ".idea", ".claude/commands", ".claude/agents", ".git/hooks", ".git/config"}
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = filepath.Join(workdir, n)
	}
	return out
}

// sweepStubs removes the mount-point files srt left for paths that were
// missing before the run (srt killed before its cleanup: SIGKILL after
// stopGrace, a crash). A file another running sandbox has mounted is kept:
// removing it would lift that run's block. No mount table: nothing removed.
// Known race: a run that binds the file between the mount check and the
// removal loses that block (unlinking a mount point detaches it in other
// namespaces). srt's own cleanup on every normal exit removes its files with
// no mount check at all, so the sweep adds less than srt already has.
func sweepStubs(missing []string, mounts func() (map[string]bool, error), out io.Writer) {
	var stubs []string
	for _, f := range missing {
		if IsStub(f) || isEmptyDir(f) {
			stubs = append(stubs, f)
		}
	}
	if len(stubs) == 0 {
		return
	}
	m, err := mounts()
	if err != nil {
		fmt.Fprintf(out, "sandboxai: srt left empty files or folders (%s), not removed: %v; `sandboxai doctor --fix-leftovers` removes them (F57)\n", strings.Join(stubs, ", "), err)
		return
	}
	stale, _ := SplitInUse(stubs, m)
	var removed, failed []string
	for _, f := range stale {
		if err := os.Remove(f); err != nil {
			failed = append(failed, f)
			continue
		}
		removed = append(removed, f)
	}
	if len(removed) > 0 {
		fmt.Fprintf(out, "sandboxai: removed %s: empty files or folders srt left when it stopped without its cleanup (F57)\n", strings.Join(removed, ", "))
	}
	if len(failed) > 0 {
		fmt.Fprintf(out, "sandboxai: could not remove %s, empty files or folders srt left; `sandboxai doctor --fix-leftovers` removes them (F57)\n", strings.Join(failed, ", "))
	}
}

// IsStub: srt's mount-point file for a missing deny-write path on Linux
// (F57): regular, empty, mode 0444 or less (srt creates it 0444, the umask
// may narrow that).
func IsStub(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular() && fi.Size() == 0 && fi.Mode().Perm()&^0o444 == 0
}

// SplitInUse: mountinfo lists resolved paths, so a file is matched as found
// and with its folder's symlinks resolved (a linked home or project).
func SplitInUse(files []string, mounts map[string]bool) (stale, inUse []string) {
	for _, f := range files {
		real := f
		if dir, err := filepath.EvalSymlinks(filepath.Dir(f)); err == nil {
			real = filepath.Join(dir, filepath.Base(f))
		}
		if mounts[f] || mounts[real] {
			inUse = append(inUse, f)
		} else {
			stale = append(stale, f)
		}
	}
	return stale, inUse
}

// MountPoints returns the mount points of every process this user can see.
// bubblewrap binds / at /, so a sandbox's mount points are host paths.
func MountPoints() (map[string]bool, error) {
	files, _ := filepath.Glob("/proc/[0-9]*/mountinfo")
	exists := func(p string) bool { _, err := os.Lstat(p); return err == nil }
	return readMountPoints(files, os.ReadFile, procOwner, exists, os.Getuid())
}

// procOwner returns the real uid of /proc/PID from its status file: the
// folder's owner is root for a non-dumpable process of this user. status
// unreadable (hidepid denies only other users'): the folder's owner.
func procOwner(dir string) (int, bool) {
	if b, err := os.ReadFile(filepath.Join(dir, "status")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if f := strings.Fields(line); len(f) > 1 && f[0] == "Uid:" {
				uid, err := strconv.Atoi(f[1])
				return uid, err == nil
			}
		}
	}
	return fileOwner(dir)
}

// readMountPoints fails closed: no mount table must not read as "no run is
// using these files". Skipped: a process that exited meanwhile, a zombie
// (EINVAL: no namespaces, so no mounts), and one of another user that hidepid
// denies (a sandbox runs as this user; hidepid never denies a user's own).
func readMountPoints(files []string, read func(string) ([]byte, error), owner func(string) (int, bool), exists func(string) bool, uid int) (map[string]bool, error) {
	if _, err := read("/proc/self/mountinfo"); err != nil {
		return nil, fmt.Errorf("cannot read the mount table, so files a running sandbox uses can't be told apart: %w", err)
	}
	m := map[string]bool{}
	for _, f := range files {
		b, err := read(f)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) || errors.Is(err, syscall.EINVAL) {
				continue
			}
			if o, ok := owner(filepath.Dir(f)); ok && o != uid || !ok && !exists(filepath.Dir(f)) {
				continue // another user's, or exited meanwhile
			}
			return nil, fmt.Errorf("cannot read %s, so files a running sandbox uses can't be told apart: %w", f, err)
		}
		for _, p := range parseMountInfo(string(b)) {
			m[p] = true
		}
	}
	return m, nil
}

// parseMountInfo returns the mount point column (5th) of /proc/PID/mountinfo,
// with the kernel's octal escapes (\040 for a space) undone.
func parseMountInfo(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		out = append(out, unescapeOctal(fields[4]))
	}
	return out
}

func unescapeOctal(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
