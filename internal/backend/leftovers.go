package backend

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Leftovers (F57): on Linux bubblewrap makes an empty read-only file on the
// host for each missing deny-write path; srt removes them when it exits
// normally or on SIGTERM. A srt killed hard leaves them, and the agent outside
// reads them. `sandboxai doctor` finds them, --fix-leftovers removes them.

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
	return readMountPoints(files, os.ReadFile, fileOwner, exists, os.Getuid())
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
