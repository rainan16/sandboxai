package policy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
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

// LOGNAME passes like USER: unset, tools (and Claude Code) fall back to root.
func TestDefaultPassesLogname(t *testing.T) {
	if env := Default(t.TempDir()).Env; !slices.Contains(env, "LOGNAME") || !slices.Contains(env, "USER") {
		t.Errorf("Default Env = %v, want LOGNAME and USER", env)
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

// A scratch or wrong HOME must not open the account's real home: both are
// hidden, both get the credential denies, neither may be a workdir.
func TestDefaultHidesAccountHome(t *testing.T) {
	defer func(f func() string) { accountHome = f }(accountHome)
	defer func(d func() platform.Info) { detect = d }(detect)
	detect = func() platform.Info { return platform.Info{OS: "linux"} } // no WSL hides
	base := t.TempDir()
	scratch, acct := filepath.Join(base, "scratch"), filepath.Join(base, "users", "andi")
	for _, d := range []string{scratch, acct} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", scratch)
	accountHome = func() string { return acct }
	if got := AccountHome(); got != acct {
		t.Errorf("AccountHome() = %q, want %q", got, acct)
	}
	p := Default(filepath.Join(acct, "src", "app"))
	for _, h := range []string{scratch, acct} {
		if !slices.Contains(p.HideRead, h) {
			t.Errorf("%s not hidden: %v", h, p.HideRead)
		}
		if !slices.Contains(p.Deny, filepath.Join(h, ".ssh")) {
			t.Errorf("%s/.ssh not denied", h)
		}
	}
	if err := p.Validate(); err != nil {
		t.Errorf("project below the account home refused: %v", err)
	}
	if err := ValidatePath(filepath.Join(base, "users")); err == nil {
		t.Error("parent of the account home accepted")
	}
	// A link to $HOME (/home -> /var/home) is the same home.
	link := filepath.Join(base, "link")
	if err := os.Symlink(scratch, link); err != nil {
		t.Fatal(err)
	}
	same := []string{scratch, link, "/", filepath.Join(base, "missing"), ""}
	// Another case spelling, where the disk ignores case (macOS default).
	if upper := filepath.Join(base, "SCRATCH"); func() bool { _, err := os.Stat(upper); return err == nil }() {
		same = append(same, upper)
	}
	// Same home, linked or in another case, / (system users), missing or
	// unknown: only $HOME.
	for _, a := range same {
		accountHome = func() string { return a }
		if got := Default("/work").HideRead; !slices.Equal(got, []string{scratch}) || AccountHome() != "" {
			t.Errorf("account home %q: hidden %v, want only $HOME", a, got)
		}
	}
}

// RouteName undoes RouteHost (any case); other hosts are no route.
func TestRouteHostName(t *testing.T) {
	for _, name := range []string{"anthropic", "git-github-com", "mcp-1"} {
		if got, ok := RouteName(RouteHost(name)); !ok || got != name {
			t.Errorf("RouteName(RouteHost(%q)) = %q, %v", name, got, ok)
		}
	}
	if got, ok := RouteName("Anthropic.SandboxAI.Internal"); !ok || got != "anthropic" {
		t.Errorf("mixed case: %q, %v", got, ok)
	}
	if got, ok := RouteName("anthropic.sandboxai.internal."); !ok || got != "anthropic" {
		t.Errorf("trailing dot: %q, %v", got, ok)
	}
	for _, host := range []string{"api.anthropic.com", "sandboxai.internal", ".sandboxai.internal", "x.sandboxai.internal.evil.com"} {
		if got, ok := RouteName(host); ok {
			t.Errorf("RouteName(%q) = %q, want no route", host, got)
		}
	}
}

// Route names must make RouteHost a valid host and be lower case (Load
// lower-cases a policy file's); no name twice.
func TestValidateRouteName(t *testing.T) {
	for name, ok := range map[string]bool{"anthropic": true, "git-github-com": true, "mcp-1": true, "a": true,
		"corp.gw": true, "my_gw": true, "MyGateway": false,
		"": false, "-x": false, "x.": false, "a..b": false, "_x": false, "x_": false, "a/b": false, "a:1": false,
		strings.Repeat("a", 64): false, strings.Repeat("a.", 120) + "a": false} {
		p := Default("/work")
		p.Network.Routes = []Route{{Name: name, Upstream: "https://example.com"}}
		if err := p.Validate(); (err == nil) != ok {
			t.Errorf("route %q: err %v, want ok=%v", name, err, ok)
		}
	}
	p := Default("/work")
	p.Network.Routes = []Route{{Name: "gw", Upstream: "https://example.com"}, {Name: "gw", Upstream: "https://example.org"}}
	if p.Validate() == nil {
		t.Error("route gw twice: accepted")
	}
}

// Load lower-cases route names and domains (they match in any case; a
// mixed-case route name used to answer 404), so a preset then replaces a
// user route named in another case and two names equal in any case clash.
func TestLoadLowerCase(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		path := filepath.Join(dir, "p.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	p, err := Load(write(`{"network":{"allow_domains":["GitLab.com","gitlab.com"],"routes":[{"name":"OpenAI","upstream":"https://gw.example.com"}]}}`), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.Network.AllowDomains, []string{"gitlab.com"}) || p.Network.Routes[0].Name != "openai" {
		t.Errorf("domains %v, route %q", p.Network.AllowDomains, p.Network.Routes[0].Name)
	}
	p.SetRoute(Presets["openai"])
	if len(p.Network.Routes) != 1 || p.Network.Routes[0].Upstream != Presets["openai"].Upstream {
		t.Errorf("routes %+v, want only the preset", p.Network.Routes)
	}
	if _, err := Load(write(`{"network":{"routes":[{"name":"gw","upstream":"https://a.example.com"},{"name":"GW","upstream":"https://b.example.com"}]}}`), dir); err == nil {
		t.Error("routes gw and GW: accepted")
	}
}
