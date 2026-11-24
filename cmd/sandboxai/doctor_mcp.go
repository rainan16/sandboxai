package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/rainan16/sandboxai/internal/policy"
)

// fixMCP applies the fixes doctorMCP prints (`doctor --fix-mcp`, G16): per
// server, after a yes, it backs up ~/.claude.json once, swaps the
// mcp-remote wrapper for the routable http entry in that file, checks the
// connection with `claude mcp get` and, if the user agrees, puts the old
// entry back when the check fails.
func fixMCP(in io.Reader, out io.Writer, terminal bool) int {
	home, err := os.UserHomeDir()
	if err != nil {
		return fail(err)
	}
	var todo []policy.MCPHostOnly
	for _, s := range policy.ClaudeMCPHostOnly(home) {
		if len(s.New) > 0 {
			todo = append(todo, s)
		}
	}
	if len(todo) == 0 {
		fmt.Fprintln(out, "no MCP server to fix (`sandboxai doctor` lists the ones that stay on the host)")
		return 0
	}
	if !terminal {
		return fail(errors.New("--fix-mcp asks before each change: run it in a terminal"))
	}
	claude, err := exec.LookPath("claude")
	if err != nil {
		return fail(errors.New("claude not found in PATH: --fix-mcp checks the connection with `claude mcp get`"))
	}
	// SetClaudeMCPEntry refuses a link (the rename would replace it): say so
	// before the backup, a copy of the login no change follows.
	cfg := filepath.Join(home, ".claude.json")
	if fi, err := os.Lstat(cfg); err != nil {
		return fail(err)
	} else if !fi.Mode().IsRegular() {
		return fail(fmt.Errorf("%s is not a regular file (a link?): --fix-mcp would replace it; run the commands `sandboxai doctor` prints instead", cfg))
	}
	// Claude Code 2.1.331 re-reads ~/.claude.json before it saves, so an open
	// session keeps the change (tested), but it runs the old server until
	// restarted; other versions are untested.
	fmt.Fprintln(out, "close other Claude Code sessions first: they keep the old server until restarted, and a Claude Code version other than the tested 2.1.331 may save its copy of ~/.claude.json over the change")
	r := bufio.NewReader(in)
	ask := func(q string, def bool) bool {
		fmt.Fprint(out, q)
		line, err := r.ReadString('\n')
		if err != nil && line == "" {
			fmt.Fprintln(out)
			return def // EOF: the shown default
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "y", "yes":
			return true
		case "n", "no":
			return false
		}
		return def
	}
	// A user-scope server is checked outside every project: Claude ranks a
	// project or local server of the same name above it. `claude mcp get`
	// adds no projects entry for it to ~/.claude.json (tested, 2.1.331).
	neutral, err := os.MkdirTemp("", "sandboxai-mcp-")
	if err != nil {
		return fail(err)
	}
	defer os.RemoveAll(neutral)
	backup := ""
	failed := 0
	for _, s := range todo {
		fmt.Fprintf(out, "\nMCP server %q (%s scope): mcp-remote -> %s server, headers kept on the host\n", s.Name, s.ClaudeScope, mcpType(s.New))
		for _, n := range s.Notes {
			if !strings.HasPrefix(n, "test it on the host") { // this command tests itself
				fmt.Fprintln(out, "  note: "+n)
			}
		}
		if !ask("replace it? [y/N] ", false) {
			continue
		}
		if s.Dir != "" {
			if fi, err := os.Stat(s.Dir); err != nil || !fi.IsDir() {
				failed++
				fmt.Fprintf(out, "  skipped: project folder %s is gone\n", s.Dir)
				continue
			}
		}
		if backup == "" {
			if backup, err = backupClaudeConfig(home); err != nil {
				return fail(err)
			}
			fmt.Fprintf(out, "  backup: %s\n", backup)
		}
		dir := s.Dir
		if dir == "" {
			dir = neutral
		}
		restoreHint := func() {
			fmt.Fprintf(out, "  restore the backup: cp %s %s\n", backup, filepath.Join(home, ".claude.json"))
		}
		// One atomic swap in ~/.claude.json, not `claude mcp remove` + `add-json`:
		// the server is never missing, and no entry (env secrets) goes into
		// argv, where any process could read it.
		if err := policy.SetClaudeMCPEntry(home, s.Scope, s.Name, s.Old, s.New); err != nil {
			failed++
			fmt.Fprintf(out, "  not changed: %v\n", err)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		cmd := exec.CommandContext(ctx, claude, "mcp", "get", s.Name)
		cmd.Dir = dir
		o, _ := cmd.CombinedOutput()
		cancel()
		status := mcpStatus(string(o))
		if strings.Contains(status, "Connected") {
			fmt.Fprintf(out, "  done: %s (restart running Claude sessions; inside: `sandboxai run claude mcp list`)\n", status)
			continue
		}
		failed++
		fmt.Fprintf(out, "  the new entry does not connect: %s\n", status)
		if ask("put the old entry back? [Y/n] ", true) {
			if err := policy.SetClaudeMCPEntry(home, s.Scope, s.Name, s.New, s.Old); err != nil {
				fmt.Fprintf(out, "  could not put the old entry back: %v\n", err)
				restoreHint()
			} else {
				fmt.Fprintln(out, "  old entry is back")
			}
		}
	}
	if failed > 0 {
		return 1
	}
	return 0
}

// backupClaudeConfig copies ~/.claude.json next to itself (owner-only: it
// holds the login) under a new unique name, like the printed fix's mktemp.
func backupClaudeConfig(home string) (string, error) {
	src := filepath.Join(home, ".claude.json")
	b, err := os.ReadFile(src)
	if err != nil {
		return "", fmt.Errorf("cannot back up %s: %w", src, err)
	}
	f, err := os.CreateTemp(home, ".claude.json.sandboxai-bak-*") // 0600
	if err != nil {
		return "", fmt.Errorf("cannot back up %s: %w", src, err)
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", fmt.Errorf("cannot back up %s: %w", src, err)
	}
	return f.Name(), nil
}

// mcpStatus is the Status line of `claude mcp get`, or a placeholder.
func mcpStatus(out string) string {
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "Status:"); ok {
			return strings.TrimSpace(v)
		}
	}
	return "no status (" + firstLine(out) + ")"
}

func mcpType(entry []byte) string {
	if strings.Contains(string(entry), `"type":"sse"`) {
		return "sse"
	}
	return "http"
}
