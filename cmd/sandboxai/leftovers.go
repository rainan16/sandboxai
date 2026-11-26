package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/rainan16/sandboxai/internal/policy"
)

// F57: on Linux bubblewrap makes an empty read-only file on the host for each
// missing deny-write path; a srt killed hard (SIGKILL, `wsl --shutdown`)
// leaves them, and the agent outside reads them (Claude: "keybindings.json:
// JSON Parse error"). doctor reports them, --fix-leftovers removes them.

// leftoverDirs are the folders doctor checks: ~/.claude, the shells' dotfile
// dir, this folder and its .claude.
func leftoverDirs() []string {
	var dirs []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dirs = append(dirs, filepath.Join(home, ".claude"), policy.ShellDir(home))
	}
	if wd, err := os.Getwd(); err == nil {
		dirs = append(dirs, wd, filepath.Join(wd, ".claude"))
	}
	slices.Sort(dirs)
	return slices.Compact(dirs)
}

// doctorLeftovers names the leftovers; those a running sandbox still uses are
// its live blocks, not leftovers.
func doctorLeftovers() {
	mounts, err := mountPoints()
	if err != nil {
		doctorLine("warn", "leftovers", "not checked: "+err.Error())
		return
	}
	if stale, _ := splitInUse(leftoverStubs(leftoverDirs()), mounts); len(stale) > 0 {
		doctorLine("warn", "leftovers", fmt.Sprintf("empty read-only files left by a killed sandbox run (your agent outside reads them): %s; "+
			"`sandboxai doctor --fix-leftovers` removes them", strings.Join(stale, ", ")))
	}
}

// fixLeftovers removes the leftovers after one question. A file a running
// sandbox has mounted is kept: removing it would detach that run's mount and
// lift its block. mounts is read again right before the removal: a run may
// have started while the question was open.
func fixLeftovers(in io.Reader, out io.Writer, terminal bool, mounts func() (map[string]bool, error)) int {
	m, err := mounts()
	if err != nil {
		return fail(fmt.Errorf("--fix-leftovers: %w", err))
	}
	stale, inUse := splitInUse(leftoverStubs(leftoverDirs()), m)
	for _, f := range inUse {
		fmt.Fprintf(out, "kept %s: a running sandbox uses it\n", f)
	}
	if len(stale) == 0 {
		fmt.Fprintln(out, "no leftover files")
		return 0
	}
	if !terminal {
		return fail(errors.New("--fix-leftovers asks first: run it in a terminal"))
	}
	fmt.Fprintln(out, "empty read-only files left by a killed sandbox run:")
	for _, f := range stale {
		fmt.Fprintln(out, "  "+f)
	}
	fmt.Fprint(out, "remove them? [y/N] ")
	line, _ := bufio.NewReader(in).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
		fmt.Fprintln(out, "nothing removed")
		return 0
	}
	if m, err = mounts(); err != nil {
		return fail(fmt.Errorf("--fix-leftovers: %w", err))
	}
	var errs []error
	removed := 0
	for _, f := range stale {
		// Checked again: the file may have changed or a run started since the list.
		if !isStub(f) {
			fmt.Fprintf(out, "kept %s: changed meanwhile\n", f)
			continue
		}
		if _, live := splitInUse([]string{f}, m); len(live) > 0 {
			fmt.Fprintf(out, "kept %s: a running sandbox uses it\n", f)
			continue
		}
		if err := os.Remove(f); err != nil {
			errs = append(errs, err)
			continue
		}
		removed++
	}
	fmt.Fprintf(out, "removed %d file(s)\n", removed)
	if err := errors.Join(errs...); err != nil {
		return fail(err)
	}
	return 0
}

// leftoverStubs returns the files directly in dirs that look like srt's
// mount points: regular, empty, mode 0444. Empty folders are left alone:
// they look like any other.
func leftoverStubs(dirs []string) []string {
	var out []string
	for _, d := range dirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if f := filepath.Join(d, e.Name()); isStub(f) {
				out = append(out, f)
			}
		}
	}
	return out
}

func isStub(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular() && fi.Size() == 0 && fi.Mode().Perm() == 0o444
}

// splitInUse: mountinfo lists resolved paths, so a file is matched as found
// and with its folder's symlinks resolved (a linked home or project).
func splitInUse(files []string, mounts map[string]bool) (stale, inUse []string) {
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

// mountPoints returns the mount points of every process this user can see.
// bubblewrap binds / at /, so a sandbox's mount points are host paths. It
// fails when /proc cannot be read: no mount table must not read as "no run
// is using these files".
func mountPoints() (map[string]bool, error) {
	if _, err := os.ReadFile("/proc/self/mountinfo"); err != nil {
		return nil, fmt.Errorf("cannot read the mount table, so files a running sandbox uses can't be told apart: %w", err)
	}
	m := map[string]bool{}
	files, _ := filepath.Glob("/proc/[0-9]*/mountinfo")
	for _, f := range files {
		b, err := os.ReadFile(f) // a process may have exited meanwhile
		if err != nil {
			continue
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
