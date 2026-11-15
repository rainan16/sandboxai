package policy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestClaudeAgent(t *testing.T) {
	home := "/home/u"
	// No API key on the host: subscription login, token as Bearer.
	t.Setenv("ANTHROPIC_API_KEY", "")
	p := Default("/work")
	claudeAgent(&p, home, nil)
	r := p.Network.Routes[0]
	if r.Source != "claude-oauth" || r.SecretFrom != "ANTHROPIC_AUTH_TOKEN" || r.Header != "Authorization" {
		t.Fatalf("oauth route %+v", r)
	}
	if !slices.Contains(p.ReadWrite, filepath.Join(home, ".claude")) {
		t.Fatal("~/.claude not writable")
	}
	// G15: the host's global config is never writable; the agent uses its own.
	for _, rw := range p.ReadWrite {
		if strings.HasPrefix(rw, filepath.Join(home, ".claude.json")) {
			t.Fatalf("host ~/.claude.json writable via %s", rw)
		}
	}
	if p.SetEnv["CLAUDE_CONFIG_DIR"] != filepath.Join(home, ".claude") {
		t.Fatalf("CLAUDE_CONFIG_DIR = %q", p.SetEnv["CLAUDE_CONFIG_DIR"])
	}
	if !slices.Contains(p.DenyWrite, filepath.Join(home, ".claude", ".config.json")) {
		t.Fatal("legacy ~/.claude/.config.json must not be writable")
	}
	if !slices.Contains(p.DenyWrite, filepath.Join(home, ".claude", "settings.json")) {
		t.Fatal("settings.json must stay read-only")
	}
	if !slices.Contains(p.Deny, filepath.Join(home, ".claude", ".credentials.json")) {
		t.Fatal("stored login must be unreadable")
	}

	// API key on the host wins.
	t.Setenv("ANTHROPIC_API_KEY", "sk-x")
	p = Default("/work")
	claudeAgent(&p, home, nil)
	if r := p.Network.Routes[0]; r.Source != "" || r.SecretFrom != "ANTHROPIC_API_KEY" {
		t.Fatalf("api key route %+v", r)
	}
}

// `--secret anthropic` plus the claude preset: one route, the preset's
// (OAuth when no API key is set on the host).
func TestClaudeAgentReplacesSecretRoute(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "")
	p := Default("/work")
	if err := p.AddRoute("anthropic"); err != nil {
		t.Fatal(err)
	}
	claudeAgent(&p, "/home/u", nil)
	if len(p.Network.Routes) != 1 || p.Network.Routes[0].Source != "claude-oauth" {
		t.Fatalf("routes %+v", p.Network.Routes)
	}
}

func TestApplyAgentReportsPreset(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // presets create files under home
	p := Default("/work")
	if _, ok := p.ApplyAgent([]string{"ls"}); ok {
		t.Error("ApplyAgent(ls) = true, want false")
	}
	if p.NeedsProxy() || len(p.ReadWrite) != 0 {
		t.Error("unknown agent changed the policy")
	}
	if _, ok := p.ApplyAgent([]string{"/usr/local/bin/claude"}); !ok {
		t.Error("ApplyAgent(claude) = false, want true")
	}
}

func TestShellAgent(t *testing.T) {
	home := t.TempDir()
	dir := ShellDir(home)
	p := Default("/work")
	argv := shellAgent(&p, home, []string{"/bin/bash", "-c", "true"})
	if !slices.Equal(argv, []string{"/bin/bash", "--rcfile", filepath.Join(dir, ".bashrc"), "-c", "true"}) {
		t.Fatalf("bash argv %v", argv)
	}
	if p.SetEnv["HISTFILE"] != filepath.Join(dir, ".bash_history") || p.SetEnv["ZDOTDIR"] != dir {
		t.Fatalf("env %v", p.SetEnv)
	}
	if !slices.Contains(p.ReadWrite, dir) || !slices.Contains(p.DenyWrite, filepath.Join(dir, ".zshrc")) {
		t.Fatalf("shell dir: rw %v, deny write %v", p.ReadWrite, p.DenyWrite)
	}
	if slices.Contains(p.ReadWrite, filepath.Join(home, ".zshrc")) || slices.Contains(p.ReadOnly, filepath.Join(home, ".zshrc")) {
		t.Fatal("real ~/.zshrc must stay hidden")
	}

	p = Default("/work")
	if argv := shellAgent(&p, home, []string{"zsh", "-i"}); !slices.Equal(argv, []string{"zsh", "-i"}) {
		t.Fatalf("zsh argv %v", argv)
	}
}

// Sessions get the sandbox note; subcommands are left alone; a user's own
// --append-system-prompt is kept and extended.
func TestAppendClaudePrompt(t *testing.T) {
	const note = "NOTE"
	for _, c := range []struct{ in, want []string }{
		{[]string{"claude"}, []string{"claude", "--append-system-prompt", note}},
		{[]string{"claude", "-p", "hi"}, []string{"claude", "--append-system-prompt", note, "-p", "hi"}},
		{[]string{"claude", "fix it"}, []string{"claude", "--append-system-prompt", note, "fix it"}},
		{[]string{"claude", "mcp", "list"}, []string{"claude", "mcp", "list"}},
		{[]string{"claude", "--append-system-prompt", "mine"}, []string{"claude", "--append-system-prompt", "mine\n\n" + note}},
		{[]string{"claude", "--append-system-prompt=mine"}, []string{"claude", "--append-system-prompt=mine\n\n" + note}},
	} {
		if got := appendClaudePrompt(nil, "", c.in, note); !slices.Equal(got, c.want) {
			t.Errorf("%q: got %q, want %q", c.in, got, c.want)
		}
	}
}

func TestSandboxNoteListsGrants(t *testing.T) {
	n := SandboxNote(Grants{Hosts: []string{"gitlab.com", "*.gitlab.com"}, Workdir: "/work", Read: []string{"/docs"}, Write: []string{"/out"}, HelpInside: true})
	for _, want := range []string{"gitlab.com, *.gitlab.com", "sandboxai allow net", "Writable folders: /work, /out.", "read-only folders: /docs.", "sandboxai allow read PATH", "sandboxai allow write PATH", "`sandboxai help`"} {
		if !strings.Contains(n, want) {
			t.Errorf("note lacks %q: %s", want, n)
		}
	}
	if n := SandboxNote(Grants{Workdir: "/work"}); !strings.Contains(n, "Allowed hosts: none") || !strings.Contains(n, "read-only folders: none") {
		t.Errorf("empty note: %s", n)
	}
}

// Only agents with a model get the note; it lists the final allow list.
func TestApplyAgentInstructs(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // presets create and sync files in home
	p := Default("/work")
	p.Network.AllowDomains = []string{"gitlab.com"}
	p.ReadOnly = []string{"/docs"}
	argv, ok := p.ApplyAgent([]string{"claude"})
	if !ok || len(argv) != 3 || argv[1] != "--append-system-prompt" || !strings.Contains(argv[2], "gitlab.com") {
		t.Errorf("claude argv: %q", argv)
	}
	// User grants are listed, the preset's own config dirs are not.
	if note := argv[2]; !strings.Contains(note, "read-only folders: /docs.") || strings.Contains(note, ".claude") {
		t.Errorf("claude note folders: %s", note)
	}
	p = Default("/work")
	if argv, _ := p.ApplyAgent([]string{"zsh", "-i"}); !slices.Equal(argv, []string{"zsh", "-i"}) {
		t.Errorf("zsh argv: %q", argv)
	}
}

// Strict mode tells the agent the model API's web tools are blocked too.
func TestSandboxNoteStrict(t *testing.T) {
	if n := SandboxNote(Grants{Workdir: "/work"}); strings.Contains(n, "Strict mode") {
		t.Error("note mentions strict mode while it is off")
	}
	n := SandboxNote(Grants{Workdir: "/work", Strict: true})
	if !strings.Contains(n, "web search, web fetch") || !strings.Contains(n, "sandboxai allow web-search") {
		t.Errorf("strict note: %s", n)
	}
	if n := SandboxNote(Grants{Workdir: "/work"}); !strings.Contains(n, "sandboxai allow local-ports") || !strings.Contains(n, "only your HTTP(S)_PROXY") {
		t.Error("note does not say how to allow local ports")
	}
	if n := SandboxNote(Grants{Workdir: "/work", AllowLocalPorts: true}); strings.Contains(n, "allow local-ports") || !strings.Contains(n, "You may listen") {
		t.Errorf("local ports note: %s", n)
	}
	if n := SandboxNote(Grants{Workdir: "/work", Strict: true}); !strings.Contains(n, "strict mode blocks them") || !strings.Contains(n, "sandboxai strict off") || !strings.Contains(n, "allow local ports") {
		t.Errorf("strict local ports note: %s", n)
	}
	// Already allowed: strict mode is the only thing to change.
	if n := SandboxNote(Grants{Workdir: "/work", Strict: true, AllowLocalPorts: true}); strings.Contains(n, "You may listen") || strings.Contains(n, "allow local ports") || !strings.Contains(n, "sandboxai strict off") {
		t.Errorf("strict note with local ports allowed: %s", n)
	}
	n = SandboxNote(Grants{Workdir: "/work", Strict: true, WebSearch: true})
	if strings.Contains(n, "web search, web fetch") || strings.Contains(n, "allow web-search") {
		t.Errorf("strict note with web search allowed: %s", n)
	}
}

// The note points to `sandboxai help` only when the binary is readable inside.
func TestSandboxNoteHelp(t *testing.T) {
	if n := SandboxNote(Grants{Workdir: "/work"}); strings.Contains(n, "sandboxai help") {
		t.Errorf("note points to help without HelpInside: %s", n)
	}
	for _, tc := range []struct {
		path, dir string
		want      bool
	}{
		{"/home/u/go/bin/sandboxai", "/home/u", true},
		{"/home/u", "/home/u", true},
		{"/usr/local/bin/sandboxai", "/home/u", false},
		{"/home/user2/bin/sandboxai", "/home/u", false},
	} {
		if got := within(tc.path, tc.dir); got != tc.want {
			t.Errorf("within(%q, %q) = %v, want %v", tc.path, tc.dir, got, tc.want)
		}
	}
}

// A symlinked home or grant still contains the (resolved) binary path.
func TestRealPathSymlink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.MkdirAll(filepath.Join(real, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "home")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	exe := realPath(filepath.Join(link, "bin"))
	if !within(exe, realPath(link)) {
		t.Errorf("within(%q, realPath(%q)) = false, want true", exe, link)
	}
}

// Deny wins over grants for the help pointer; glob denies are skipped.
func TestHelpInsideDeny(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.Symlink(exe, filepath.Join(bin, "sandboxai")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	dir := filepath.Dir(realPath(exe))
	for _, tc := range []struct {
		name string
		p    Policy
		want bool
	}{
		{"visible", Policy{}, true},
		{"hidden", Policy{HideRead: []string{dir}}, false},
		{"hidden, granted", Policy{HideRead: []string{dir}, ReadOnly: []string{dir}}, true},
		{"granted, denied", Policy{HideRead: []string{dir}, ReadOnly: []string{dir}, Deny: []string{dir}}, false},
		{"glob deny", Policy{Deny: []string{"**/.env"}}, true},
	} {
		if got := helpInside(&tc.p); got != tc.want {
			t.Errorf("%s: helpInside = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Linux: the note describes srt's bubblewrap behaviour and never suggests
// `allow local-ports`, which Linux refuses (gap P6).
func TestSandboxNoteLinux(t *testing.T) {
	for _, g := range []Grants{{Workdir: "/work", Linux: true}, {Workdir: "/work", Linux: true, Strict: true, AllowLocalPorts: true}} {
		n := SandboxNote(g)
		for _, want := range []string{"private localhost", "Connection refused", "No such file or directory", "Read-only file system", "thrown away", "Unix sockets"} {
			if !strings.Contains(n, want) {
				t.Errorf("linux note lacks %q: %s", want, n)
			}
		}
		if strings.Contains(n, "allow local-ports") || strings.Contains(n, "bind: operation not permitted") || strings.Contains(n, "/mnt") {
			t.Errorf("linux note has macOS or WSL text: %s", n)
		}
	}
	if n := SandboxNote(Grants{Workdir: "/work", Linux: true, WSL: true}); !strings.Contains(n, "Windows drives are hidden") {
		t.Errorf("wsl note lacks /mnt: %s", n)
	}
	if n := SandboxNote(Grants{Workdir: "/work"}); strings.Contains(n, "private localhost") {
		t.Errorf("macOS note has Linux text: %s", n)
	}
}
