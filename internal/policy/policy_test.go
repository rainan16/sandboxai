package policy

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/rainan16/sandboxai/internal/platform"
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

// WSL2: Windows drives (also outside /mnt) and interop are hidden by
// default, and a policy file cannot drop them; plain Linux is unchanged.
func TestDefaultHidesWSL(t *testing.T) {
	defer func(d func() platform.Info) { detect = d }(detect)
	detect = func() platform.Info {
		return platform.Info{OS: "linux", WSL: 2, WinDrives: []string{"/mnt/c", "/d"}}
	}
	p := Default("/mnt/c/work")
	for _, d := range []string{"/mnt", "/run/WSL", "/d"} {
		if !slices.Contains(p.HideRead, d) {
			t.Fatalf("wsl: %s not hidden: %v", d, p.HideRead)
		}
	}
	if slices.Contains(p.HideRead, "/mnt/c") {
		t.Fatalf("wsl: /mnt/c listed twice (below /mnt): %v", p.HideRead)
	}
	path := filepath.Join(t.TempDir(), "p.json")
	if err := os.WriteFile(path, []byte(`{"hide_read": []}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err := Load(path, "/mnt/c/work"); err != nil || !slices.Contains(p.HideRead, "/mnt") {
		t.Fatalf("policy file dropped /mnt: %v %v", p.HideRead, err)
	}
	detect = func() platform.Info { return platform.Info{OS: "linux"} }
	if p := Default("/work"); slices.Contains(p.HideRead, "/mnt") {
		t.Fatalf("linux: /mnt hidden: %v", p.HideRead)
	}
}

// WSL2: a drive, /mnt or a Windows profile as workdir or grant would re-open
// what WSLHidden hides (Windows home: .ssh, AppData).
func TestValidatePathWSL(t *testing.T) {
	defer func(d func() platform.Info) { detect = d }(detect)
	detect = func() platform.Info {
		return platform.Info{OS: "linux", WSL: 2, WinDrives: []string{"/mnt/c", "/d"}}
	}
	for _, bad := range []string{"/mnt", "/mnt/c", "/d", "/mnt/c/Users", "/mnt/c/users/andi", "/d/Users/andi", "/mnt/c/Users/andi/"} {
		if err := ValidatePath(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if err := (Policy{Workdir: "/mnt/c/Users/andi"}).Validate(); err == nil {
		t.Error("workdir on the Windows profile accepted")
	}
	for _, ok := range []string{"/mnt/c/Users/andi/src/app", "/mnt/c/work", "/d/projects", "/mnt/wsl"} {
		if err := ValidatePath(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	// Not WSL: /mnt is an ordinary folder.
	detect = func() platform.Info { return platform.Info{OS: "linux"} }
	if err := ValidatePath("/mnt/c"); err != nil {
		t.Errorf("linux: /mnt/c refused: %v", err)
	}
}
