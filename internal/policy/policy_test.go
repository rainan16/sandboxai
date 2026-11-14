package policy

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Project-level agent config runs on the host later; the sandbox must not write it.
func TestDefaultDeniesProjectAgentConfig(t *testing.T) {
	p := Default("/work")
	for _, f := range []string{".claude/settings.json", ".claude/settings.local.json", ".claude/hooks", ".claude/skills", ".mcp.json"} {
		if !slices.Contains(p.DenyWrite, filepath.Join("/work", f)) {
			t.Errorf("DenyWrite misses %s", f)
		}
	}
}

// A policy file may add to the deny lists but never drop the built-in ones.
func TestLoadKeepsBuiltinDenyLists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(`{"deny": ["/extra"], "deny_write": []}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Load(path, "/work")
	if err != nil {
		t.Fatal(err)
	}
	def := Default("/work")
	for _, d := range append([]string{"/extra"}, def.Deny...) {
		if !slices.Contains(p.Deny, d) {
			t.Errorf("Deny misses %s", d)
		}
	}
	for _, d := range def.DenyWrite {
		if !slices.Contains(p.DenyWrite, d) {
			t.Errorf("DenyWrite misses %s", d)
		}
	}
	// No duplicates when the file repeats a default.
	seen := map[string]bool{}
	for _, d := range p.Deny {
		if seen[d] {
			t.Errorf("duplicate deny %s", d)
		}
		seen[d] = true
	}
}

// The workdir is writable, so it must not be the disk, the home directory or
// a parent of it: that would undo the hidden home (G1) and let the agent
// write ~/.zshrc.
func TestLoadRejectsBroadWorkdir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, wd := range []string{"/", home, filepath.Dir(home)} {
		if _, err := Load("", wd); err == nil {
			t.Errorf("workdir %s: accepted, want error", wd)
		}
	}
	if _, err := Load("", filepath.Join(home, "project")); err != nil {
		t.Errorf("project workdir: %v", err)
	}
}

// A policy file can neither unhide the home nor grant what the flags may not.
func TestLoadPolicyFileChecks(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := t.TempDir()
	load := func(js string) (Policy, error) {
		path := filepath.Join(dir, "policy.json")
		if err := os.WriteFile(path, []byte(js), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path, "/work")
	}
	p, err := load(`{"hide_read": [], "set_env": {"FOO": "1"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(p.HideRead, home) {
		t.Errorf("hide_read [] dropped the home: %v", p.HideRead)
	}
	for _, js := range []string{
		`{"workdir": "/"}`,
		`{"read_write": ["/"]}`,
		`{"read_only": ["` + home + `"]}`,
		`{"network": {"allow_domains": ["*"]}}`,
		`{"env": ["PATH", "GITHUB_TOKEN"]}`,
		`{"set_env": {"FOO": "1", "NPM_TOKEN": "npm_x"}}`,
	} {
		if _, err := load(js); err == nil {
			t.Errorf("%s: accepted, want error", js)
		}
	}
}
