package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/rainan16/sandboxai/internal/backend"
	"github.com/rainan16/sandboxai/internal/policy"
)

// F57: on Linux bubblewrap makes an empty read-only file on the host for each
// missing deny-write path; a srt killed hard (SIGKILL, `wsl --shutdown`)
// leaves them, and the agent outside reads them (Claude: "keybindings.json:
// JSON Parse error"). doctor reports them, --fix-leftovers removes them.

// leftoverPaths are the paths doctor checks: those srt and the presets
// protect in ~/.claude, the shells' dotfile dir and this folder (a run's
// workdir). Only these names: an empty read-only file elsewhere is the user's.
func leftoverPaths() []string {
	var paths []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		_, claude := policy.ClaudeConfigProtected(home)
		paths = append(append(paths, claude...), policy.ShellProtected(home)...)
	}
	if wd, err := os.Getwd(); err == nil {
		// Not the G28 git paths: denied only when they exist, never stubbed.
		paths = append(append(paths, policy.ProjectAgentConfig(wd)...), backend.SrtCwdDeny(wd)...)
	}
	paths = slices.DeleteFunc(paths, func(p string) bool { return strings.Contains(p, "*") })
	slices.Sort(paths)
	return slices.Compact(paths)
}

// doctorLeftovers names the leftovers; those a running sandbox still uses are
// its live blocks, not leftovers.
func doctorLeftovers() {
	mounts, err := backend.MountPoints()
	if err != nil {
		doctorLine("warn", "leftovers", "not checked: "+err.Error())
		return
	}
	stale, inUse := backend.SplitInUse(leftoverStubs(leftoverPaths()), mounts)
	if len(stale) == 0 && len(inUse) == 0 {
		doctorLine("ok", "leftovers", "none")
	}
	if len(stale) > 0 {
		doctorLine("warn", "leftovers", fmt.Sprintf("empty read-only files left by a killed sandbox run (your agent outside reads them): %s; "+
			"`sandboxai doctor --fix-leftovers` removes them", strings.Join(stale, ", ")))
	}
	if len(inUse) > 0 {
		doctorLine("info", "leftovers", fmt.Sprintf("%d in use by a running sandbox", len(inUse)))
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
	stale, inUse := backend.SplitInUse(leftoverStubs(leftoverPaths()), m)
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
		if !backend.IsStub(f) {
			fmt.Fprintf(out, "kept %s: changed meanwhile\n", f)
			continue
		}
		if _, live := backend.SplitInUse([]string{f}, m); len(live) > 0 {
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

// leftoverStubs returns the paths that are srt mount-point files
// (backend.IsStub).
func leftoverStubs(paths []string) []string {
	return slices.DeleteFunc(slices.Clone(paths), func(p string) bool { return !backend.IsStub(p) })
}
