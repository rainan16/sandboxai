package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeClaudeMCP puts a `claude` on PATH that logs its args and working
// folder (one call per line) and answers `mcp get` with the given status.
func fakeClaudeMCP(t *testing.T, status string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script as claude")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	script := "#!/bin/sh\necho \"$* @ $(pwd)\" >> '" + log + "'\n" +
		"[ \"$2\" = get ] && printf '%s:\\n  Scope: %s\\n  Status: " + status + "\\n' \"$3\" \"${FAKE_SCOPE:-User config (available in all your projects)}\"\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "claude"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return log
}

const fixMCPOld = `{"command":"npx","args":["-y","mcp-remote","https://hub.example.com/mcp","--header","Authorization: Bearer ${MCP_FIX_TOKEN}"],"env":{"NODE_OPTIONS":"x"}}`

func fixMCPHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MCP_FIX_TOKEN", "x")
	cfg := `{"numStartups":3,"mcpServers":{"hub":` + fixMCPOld + `,"other":{"command":"x"}}}`
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}

// hubEntry returns the hub entry and checks the rest of the file is kept.
func hubEntry(t *testing.T, home string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(home, ".claude.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		NumStartups int                        `json:"numStartups"`
		Servers     map[string]json.RawMessage `json:"mcpServers"`
	}
	compact := func(r json.RawMessage) string {
		var c bytes.Buffer
		_ = json.Compact(&c, r)
		return c.String()
	}
	if err := json.Unmarshal(b, &cfg); err != nil || cfg.NumStartups != 3 || compact(cfg.Servers["other"]) != `{"command":"x"}` {
		t.Fatalf("rest of ~/.claude.json changed: %s", b)
	}
	return compact(cfg.Servers["hub"])
}

// G16: --fix-mcp asks, backs up, swaps the entry in ~/.claude.json and
// checks it with `claude mcp get` outside the current folder; a failed
// check offers the old entry back (default yes); no means nothing.
func TestFixMCP(t *testing.T) {
	const fixed = `{"headers":{"Authorization":"Bearer ${MCP_FIX_TOKEN}"},"type":"http","url":"https://hub.example.com/mcp"}`
	cases := []struct {
		name, status, answers string
		wantCode              int
		wantGet, wantBackup   bool
		wantEntry             string
	}{
		{"no", "✔ Connected", "\n", 0, false, false, fixMCPOld},
		{"yes, connects", "✔ Connected", "y\n", 0, true, true, fixed},
		{"yes, fails, rolled back", "✘ Failed to connect", "y\n\n", 1, true, true, fixMCPOld},
		{"yes, fails, kept", "✘ Failed to connect", "y\nn\n", 1, true, true, fixed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			home := fixMCPHome(t)
			log := fakeClaudeMCP(t, c.status)
			var out bytes.Buffer
			if code := fixMCP(strings.NewReader(c.answers), &out, true); code != c.wantCode {
				t.Fatalf("exit %d, want %d\n%s", code, c.wantCode, out.String())
			}
			if !strings.Contains(out.String(), "close other Claude Code sessions first") {
				t.Fatalf("no warning about open sessions\n%s", out.String())
			}
			if got := hubEntry(t, home); got != c.wantEntry {
				t.Fatalf("hub entry %s, want %s\n%s", got, c.wantEntry, out.String())
			}
			b, _ := os.ReadFile(log)
			if got := strings.Contains(string(b), "mcp get hub @ "); got != c.wantGet {
				t.Fatalf("claude calls %q, want get: %v", b, c.wantGet)
			}
			// User scope: checked outside the current folder (a project
			// server of the same name would win there).
			if wd, _ := os.Getwd(); strings.Contains(string(b), "@ "+wd+"\n") {
				t.Fatalf("claude ran in the current folder: %q", b)
			}
			// ... in a folder of the user's own, not the shared /tmp.
			if c.wantGet && !strings.Contains(string(b), "@ "+filepath.Join(home, ".local", "state", "sandboxai", "mcp-check-")) {
				t.Fatalf("claude ran outside ~/.local/state/sandboxai: %q", b)
			}
			backups, _ := filepath.Glob(filepath.Join(home, ".claude.json.sandboxai-bak-*"))
			if (len(backups) == 1) != c.wantBackup {
				t.Fatalf("backups %q, want one: %v", backups, c.wantBackup)
			}
			for _, f := range append(backups, filepath.Join(home, ".claude.json")) {
				if fi, _ := os.Stat(f); c.wantBackup && fi.Mode().Perm() != 0o600 {
					t.Fatalf("%s mode %v, want 0600 (holds the login)", f, fi.Mode())
				}
			}
		})
	}

	// A .mcp.json in a parent folder answered: not a passed check, rolled back.
	home := fixMCPHome(t)
	fakeClaudeMCP(t, "✔ Connected")
	t.Setenv("FAKE_SCOPE", "Project config (shared via .mcp.json)")
	var shadow bytes.Buffer
	if code := fixMCP(strings.NewReader("y\n\n"), &shadow, true); code != 1 || !strings.Contains(shadow.String(), "not the user-scope one") || hubEntry(t, home) != fixMCPOld {
		t.Fatalf("shadowed check: exit %d\n%s", code, shadow.String())
	}
	t.Setenv("FAKE_SCOPE", "")

	// No terminal: never changes anything.
	home = fixMCPHome(t)
	log := fakeClaudeMCP(t, "✔ Connected")
	if code := fixMCP(strings.NewReader("y\n"), &bytes.Buffer{}, false); code == 0 {
		t.Fatal("ran without a terminal")
	}
	if _, err := os.Stat(log); err == nil || hubEntry(t, home) != fixMCPOld {
		t.Fatal("changed without a terminal")
	}

	// A linked ~/.claude.json (dotfiles): refused, the link and its target kept.
	home = fixMCPHome(t)
	target := filepath.Join(t.TempDir(), "claude.json")
	if err := os.Rename(filepath.Join(home, ".claude.json"), target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(home, ".claude.json")); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := fixMCP(strings.NewReader("y\n"), &out, true); code == 0 || strings.Contains(out.String(), "close other") {
		t.Fatalf("linked config: exit %d\n%s", code, out.String())
	}
	if fi, _ := os.Lstat(filepath.Join(home, ".claude.json")); fi.Mode()&os.ModeSymlink == 0 || hubEntry(t, home) != fixMCPOld {
		t.Fatal("linked config replaced or changed")
	}
	if b, _ := filepath.Glob(filepath.Join(home, ".claude.json.sandboxai-bak-*")); len(b) != 0 {
		t.Fatalf("backup %q left although nothing changed", b)
	}
}
