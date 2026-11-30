package policy

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rainan16/sandboxai/internal/platform"
)

func TestClaudeAgent(t *testing.T) {
	home := "/home/u"
	// No API key on the host: subscription login, token as Bearer.
	t.Setenv("HOME", t.TempDir()) // no saved token (ClaudeTokenPath)
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "")
	p := Default("/work")
	claudeAgent(&p, home, nil)
	r := p.Network.Routes[0]
	if r.Source != "claude-oauth" || r.SecretFrom != "CLAUDE_CODE_OAUTH_TOKEN" || r.Header != "Authorization" {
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

	// A long-lived token (`claude setup-token`) beats the login. Inside, the
	// placeholder takes the same variable (F52: subscription, not API billing).
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat-x")
	p = Default("/work")
	claudeAgent(&p, home, nil)
	if r := p.Network.Routes[0]; r.Source != "claude-setup-token" || r.SecretFrom != "CLAUDE_CODE_OAUTH_TOKEN" ||
		r.Header != "Authorization" || r.Prefix != "Bearer " || r.AddValue != "oauth-2025-04-20" {
		t.Fatalf("setup-token route %+v", r)
	}

	// API key on the host wins over both, as in Claude Code.
	t.Setenv("ANTHROPIC_API_KEY", "sk-x")
	p = Default("/work")
	claudeAgent(&p, home, nil)
	if r := p.Network.Routes[0]; r.Source != "" || r.SecretFrom != "ANTHROPIC_API_KEY" {
		t.Fatalf("api key route %+v", r)
	}
}

func TestClaudeCredential(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	saved, err := ClaudeTokenPath()
	if err != nil || !Within(saved, filepath.Join(home, ".config", "sandboxai")) {
		t.Fatalf("token path %q %v: must sit in the config folder (deny-listed)", saved, err)
	}
	for _, tc := range []struct {
		key, token string
		saved      bool
		want       string
	}{
		{"", "", false, ClaudeHostLogin},
		{"", "", true, ClaudeSavedToken},
		{"", "tok", true, ClaudeSetupToken},
		{"", "tok", false, ClaudeSetupToken},
		{"sk", "", false, ClaudeAPIKey},
		{"sk", "tok", true, ClaudeAPIKey},
	} {
		t.Setenv("ANTHROPIC_API_KEY", tc.key)
		t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", tc.token)
		t.Setenv("ANTHROPIC_AUTH_TOKEN", "gateway") // not used by the preset
		os.RemoveAll(filepath.Dir(saved))
		if tc.saved {
			if err := os.MkdirAll(filepath.Dir(saved), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(saved, []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if got := ClaudeCredential(); got != tc.want {
			t.Errorf("key %q token %q saved %v: %q, want %q", tc.key, tc.token, tc.saved, got, tc.want)
		}
	}
	// The run's deny list covers the saved token.
	p := Default(t.TempDir())
	if !slices.ContainsFunc(p.Deny, func(d string) bool { return Within(saved, d) }) {
		t.Fatalf("saved token %s not on the deny list", saved)
	}
}

// F55: on Linux the preset creates missing settings files in existing
// .claude folders and a missing project .mcp.json (inside they would be /dev/null, which Claude refuses);
// existing ones and missing folders stay untouched; macOS needs none.
func TestClaudeAgentMissingSettings(t *testing.T) {
	old := detect
	t.Cleanup(func() { detect = old })
	t.Setenv("HOME", t.TempDir())
	t.Setenv("ANTHROPIC_API_KEY", "sk-x")
	for _, osName := range []string{"linux", "darwin"} {
		detect = func() platform.Info { return platform.Info{OS: osName} }
		home, wd, bare := t.TempDir(), t.TempDir(), t.TempDir()
		for _, d := range []string{filepath.Join(home, ".claude"), filepath.Join(wd, ".claude")} {
			if err := os.Mkdir(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		kept := filepath.Join(wd, ".claude", "settings.json")
		if err := os.WriteFile(kept, []byte(`{"model":"x"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		p := Default(wd)
		claudeAgent(&p, home, nil)
		want := []string{filepath.Join(home, ".claude", "settings.json"), filepath.Join(home, ".claude", "keybindings.json"), filepath.Join(wd, ".claude", "settings.local.json"), filepath.Join(wd, ".mcp.json")}
		if osName != "linux" {
			want = nil
		}
		if !slices.Equal(p.AgentFiles, want) {
			t.Fatalf("%s: AgentFiles %q, want %q", osName, p.AgentFiles, want)
		}
		res, err := p.MakeAgentFiles()
		if err != nil || !slices.Equal(res.Created, want) {
			t.Fatalf("%s: created %q, %v; want %q", osName, res.Created, err, want)
		}
		for _, f := range want {
			content := map[string]string{ // Claude reports {} as invalid in these
				".mcp.json":        "{\"mcpServers\":{}}\n",
				"keybindings.json": "{\"bindings\":[]}\n",
			}[filepath.Base(f)]
			if content == "" {
				content = "{}\n"
			}
			if b, err := os.ReadFile(f); err != nil || string(b) != content {
				t.Fatalf("%s: %s = %q, %v", osName, f, b, err)
			}
		}
		if b, _ := os.ReadFile(kept); string(b) != `{"model":"x"}` {
			t.Fatalf("existing settings changed: %q", b)
		}
		// Created meanwhile: kept, not reported.
		if res, err := p.MakeAgentFiles(); err != nil || len(res.Created) != 0 {
			t.Fatalf("second call created %q, %v", res.Created, err)
		}
		// No .claude folder in the workdir: only .mcp.json (project root).
		p = Default(bare)
		claudeAgent(&p, home, nil)
		if slices.ContainsFunc(p.AgentFiles, func(f string) bool { return Within(f, bare) && filepath.Base(f) != ".mcp.json" }) {
			t.Fatalf("%s: .claude files in a workdir without .claude: %q", osName, p.AgentFiles)
		}
	}
}

// `--secret anthropic` plus the claude preset: one route, the preset's
// (OAuth when no API key is set on the host).
func TestClaudeAgentReplacesSecretRoute(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "")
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

// Sessions get the sandbox note plus the settings note (not -p runs); subcommands are left alone; a user's own
// --append-system-prompt is kept and extended.
func TestAppendClaudePrompt(t *testing.T) {
	const note = "NOTE"
	full := note + claudeSettingsNote
	for _, c := range []struct{ in, want []string }{
		{[]string{"claude"}, []string{"claude", "--append-system-prompt", full}},
		{[]string{"claude", "-p", "hi"}, []string{"claude", "--append-system-prompt", note, "-p", "hi"}},
		{[]string{"claude", "--print", "hi"}, []string{"claude", "--append-system-prompt", note, "--print", "hi"}},
		{[]string{"claude", "fix it"}, []string{"claude", "--append-system-prompt", full, "fix it"}},
		{[]string{"claude", "mcp", "list"}, []string{"claude", "mcp", "list"}},
		{[]string{"claude", "--append-system-prompt", "mine"}, []string{"claude", "--append-system-prompt", "mine\n\n" + full}},
		{[]string{"claude", "--append-system-prompt=mine"}, []string{"claude", "--append-system-prompt=mine\n\n" + full}},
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
	if !ok || len(argv) != 5 || argv[1] != "--append-system-prompt" || !strings.Contains(argv[2], "gitlab.com") {
		t.Errorf("claude argv: %q", argv)
	}
	// A new session gets its own ID for the sandboxed resume hint (F53).
	if argv[3] != "--session-id" || ClaudeResume(argv).ID != argv[4] {
		t.Errorf("claude argv without a session ID: %q", argv)
	}
	if !strings.HasSuffix(argv[2], claudeSettingsNote) {
		t.Errorf("claude note without the settings note: %s", argv[2])
	}
	// User grants are listed, the preset's own config dirs are not (the
	// settings note names ~/.claude on purpose).
	if note := strings.TrimSuffix(argv[2], claudeSettingsNote); !strings.Contains(note, "read-only folders: /docs.") || strings.Contains(note, ".claude") {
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
		if got := Within(tc.path, tc.dir); got != tc.want {
			t.Errorf("Within(%q, %q) = %v, want %v", tc.path, tc.dir, got, tc.want)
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
	if !Within(exe, realPath(link)) {
		t.Errorf("Within(%q, realPath(%q)) = false, want true", exe, link)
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
		// srt: a grant of the denied path itself opens it (F63); a grant of
		// a folder above keeps the deny.
		{"denied, granted itself", Policy{HideRead: []string{dir}, ReadOnly: []string{dir}, Deny: []string{dir}}, true},
		{"denied, folder above granted", Policy{HideRead: []string{filepath.Dir(dir)}, ReadOnly: []string{filepath.Dir(dir)}, Deny: []string{dir}}, false},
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

// An agent in the hidden home must start: only its real file is opened
// (never its folder) and it starts by that path. Outside home stays as it
// is; scripts: TestOpenAgentScript.
func TestOpenAgentBinary(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()
	versions := filepath.Join(home, ".local", "share", "claude", "versions")
	bin := filepath.Join(home, ".local", "bin")
	for _, d := range []string{versions, bin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, body string) string {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		return realPath(path)
	}
	native := write(filepath.Join(versions, "9.9.9"), "\x7fELF")
	if err := os.Symlink(native, filepath.Join(bin, "claude")); err != nil {
		t.Fatal(err)
	}
	plain := write(filepath.Join(bin, "opencode"), "\x7fELF")
	write(filepath.Join(bin, "secret-script"), "#!/bin/sh\nTOKEN=x\n")
	write(filepath.Join(outside, "bash"), "\x7fELF")

	// Planted in a sandbox-writable folder (the workdir) and on PATH: left
	// alone, so the preset's host checks still see the link.
	work := filepath.Join(home, "work")
	if err := os.MkdirAll(filepath.Join(work, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(native, filepath.Join(work, "bin", "claude")); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name, real string // real: the file opened; "" = left alone
		path       string // PATH
	}{
		{"claude", native, bin},                    // link: real file, not ~/.local/bin
		{"opencode", plain, bin},                   // real file directly in a bin folder
		{"bash", "", outside},                      // outside home
		{"missing", "", bin},                       // not found
		{"claude", "", filepath.Join(work, "bin")}, // found in a writable folder
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("PATH", c.path)
			p := Policy{Workdir: work}
			argv := p.openAgentBinary(home, []string{c.name, "-p", "hi"})
			if !slices.Equal(argv[1:], []string{"-p", "hi"}) {
				t.Fatalf("argv %q", argv)
			}
			if c.real == "" {
				if argv[0] != c.name || len(p.ReadOnly) != 0 {
					t.Fatalf("argv %q, grants %q: want left alone", argv, p.ReadOnly)
				}
				return
			}
			// Started through a link with the agent's own name (process name).
			link := filepath.Join(agentLinkDir(home, c.real), c.name)
			if argv[0] != link {
				t.Fatalf("argv[0] %q, want %s", argv[0], link)
			}
			if _, err := os.Lstat(link); err == nil {
				t.Fatal("link created before MakeAgentLinks (dry run, refused host)")
			}
			if err := p.MakeAgentLinks(); err != nil {
				t.Fatal(err)
			}
			if target, err := os.Readlink(link); err != nil || target != c.real {
				t.Fatalf("link -> %q, %v; want %s", target, err, c.real)
			}
			if !slices.Equal(p.ReadOnly, []string{c.real, link}) {
				t.Fatalf("grants %q, want only %s and its link", p.ReadOnly, c.real)
			}
		})
	}
}

// A link per target: an update between two starts gets a new link and never
// repoints the one an earlier run uses; links to removed versions go.
func TestAgentLinkPerTarget(t *testing.T) {
	home := t.TempDir()
	v1, v2 := filepath.Join(home, "v1"), filepath.Join(home, "v2")
	for _, f := range []string{v1, v2} {
		if err := os.WriteFile(f, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	l1 := filepath.Join(agentLinkDir(home, v1), "claude")
	l2 := filepath.Join(agentLinkDir(home, v2), "claude")
	if l1 == l2 {
		t.Fatal("same link for two targets")
	}
	if err := makeSymlink(v1, l1); err != nil {
		t.Fatal(err)
	}
	if err := makeSymlink(v2, l2); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.Readlink(l1); got != v1 {
		t.Errorf("first link repointed to %q", got)
	}
	os.Remove(v1)
	if err := makeSymlink(v2, l2); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(l1); err == nil {
		t.Error("link to a removed version kept")
	}
	if got, _ := os.Readlink(l2); got != v2 {
		t.Errorf("current link %q", got)
	}
	// Temp links of killed runs go once older than a minute; a fresh one may
	// belong to a run starting now.
	// (Go cannot age a symlink's mtime, so the limit moves instead.)
	tmp := l2 + ".tmp-1"
	if err := os.Symlink(v2, tmp); err != nil {
		t.Fatal(err)
	}
	if err := makeSymlink(v2, l2); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(tmp); err != nil {
		t.Error("fresh temp link removed")
	}
	defer func(d time.Duration) { tmpLinkAge = d }(tmpLinkAge)
	tmpLinkAge = -time.Hour
	if err := makeSymlink(v2, l2); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(tmp); err == nil {
		t.Error("stale temp link kept")
	}
}

// A script in home (npm, bun install) starts by its real path (a link is a
// plain file under bwrap: the script could not find its package), with its
// node_modules folder readable (never a bin folder); its interpreter is found from the
// shebang, so only one hidden in home (nvm) gets the F38 warning.
func TestOpenAgentScript(t *testing.T) {
	home, outside := t.TempDir(), t.TempDir()
	write := func(path, body string) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		return realPath(path)
	}
	link := func(target, path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	sysNode := write(filepath.Join(outside, "node"), "\x7fELF")
	npm := filepath.Join(home, ".npm-global")
	pkg := filepath.Join(npm, "lib", "node_modules", "opencode-ai")
	link(write(filepath.Join(pkg, "bin", "opencode"), "#!/usr/bin/env node\n"), filepath.Join(npm, "bin", "opencode"))
	scoped := filepath.Join(npm, "lib", "node_modules", "@openai", "codex")
	link(write(filepath.Join(scoped, "bin", "codex.js"), "#!/usr/bin/env -S node --no-warnings\n"), filepath.Join(npm, "bin", "codex"))
	plain := write(filepath.Join(npm, "bin", "tool"), "#!/bin/sh\n")
	// bun: the platform package sits next to the package in node_modules.
	bunMods := filepath.Join(home, ".bun", "install", "global", "node_modules")
	write(filepath.Join(bunMods, "opencode-linux-x64", "bin", "opencode"), "\x7fELF")
	link(write(filepath.Join(bunMods, "opencode-ai", "bin", "opencode"), "#!/usr/bin/env node\n"), filepath.Join(home, ".bun", "bin", "bunagent"))

	npmMods := realPath(filepath.Join(npm, "lib", "node_modules"))
	t.Setenv("PATH", filepath.Join(npm, "bin")+string(os.PathListSeparator)+filepath.Join(home, ".bun", "bin")+string(os.PathListSeparator)+outside)
	for _, c := range []struct{ name, real, grant string }{
		{"opencode", realPath(filepath.Join(pkg, "bin", "opencode")), npmMods},
		{"codex", realPath(filepath.Join(scoped, "bin", "codex.js")), npmMods},
		{"bunagent", realPath(filepath.Join(bunMods, "opencode-ai", "bin", "opencode")), realPath(bunMods)},
		{"tool", plain, plain}, // not in node_modules: the file only, never bin/
	} {
		p := Policy{Workdir: filepath.Join(home, "work")}
		argv := p.openAgentBinary(home, []string{c.name, "x"})
		// ~/.npm-global/bin is hidden inside: started by the real path.
		if !slices.Equal(argv, []string{c.real, "x"}) || !slices.Equal(p.ReadOnly, []string{c.grant}) || len(p.AgentLinks) != 0 {
			t.Errorf("%s: argv %q, grants %q, links %v; want %s, grant %s, no link", c.name, argv, p.ReadOnly, p.AgentLinks, c.real, c.grant)
		}
	}
	shebang := func(path string) string {
		t.Helper()
		line, ok := readShebang(path)
		if !ok {
			t.Fatalf("%s: no shebang", path)
		}
		return line
	}
	if _, ok := readShebang(sysNode); ok {
		t.Error("binary read as a script")
	}
	if got := scriptInterpreter(shebang(filepath.Join(pkg, "bin", "opencode"))); got != sysNode {
		t.Errorf("interpreter %q, want %s (system node: no warning)", got, sysNode)
	}
	if got := scriptInterpreter(shebang(plain)); got != realPath("/bin/sh") {
		t.Errorf("interpreter %q, want /bin/sh", got)
	}
	// nvm: node itself in home, the case that still warns.
	nvmNode := write(filepath.Join(home, ".nvm", "versions", "node", "v22", "bin", "node"), "\x7fELF")
	t.Setenv("PATH", filepath.Dir(nvmNode))
	if got := scriptInterpreter(shebang(filepath.Join(pkg, "bin", "opencode"))); got != nvmNode || !Within(got, realPath(home)) {
		t.Errorf("interpreter %q, want %s in home", got, nvmNode)
	}
}

// HOME points elsewhere (a scratch HOME): an agent installed in the account
// home is hidden too and must be opened like one in $HOME.
func TestOpenAgentBinaryAccountHome(t *testing.T) {
	defer func(f func() string) { accountHome = f }(accountHome)
	scratch, acct := t.TempDir(), t.TempDir()
	t.Setenv("HOME", scratch)
	accountHome = func() string { return acct }
	bin := filepath.Join(acct, ".local", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "claude"), []byte("\x7fELF"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	work := filepath.Join(scratch, "work")
	p := Policy{Workdir: work}
	argv := p.openAgentBinary(scratch, []string{"claude"})
	real := realPath(filepath.Join(bin, "claude"))
	if link := filepath.Join(agentLinkDir(scratch, real), "claude"); argv[0] != link || !slices.Contains(p.ReadOnly, real) {
		t.Fatalf("argv %q, grants %q: want %s opened via %s", argv, p.ReadOnly, real, link)
	}
}

// F55: created settings files go into the local exclude file of the repo
// the workdir is in, so git status stays clean; odd folder names are matched
// literally, a pattern is added once; no line lands through a link or a .git
// file (the agent can write both).
func TestMakeAgentFilesGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	git := func(dir string, args ...string) string {
		out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	mkClaude := func(wd string) (string, string) {
		if err := os.MkdirAll(filepath.Join(wd, ".claude"), 0o755); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(wd, ".claude", "settings.json"), filepath.Join(wd, ".claude", "settings.local.json")
	}
	repo := t.TempDir()
	git(repo, "init", "-q")
	if err := os.Remove(filepath.Join(repo, ".git", "info", "exclude")); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	wd := filepath.Join(repo, "sub #1", "[x] !")
	settings, local := mkClaude(wd)
	mcp := filepath.Join(wd, ".mcp.json")
	p := Policy{Workdir: wd, AgentFiles: []string{settings, local, mcp}}
	for range 2 { // the second run finds them missing again: no second line
		for _, f := range p.AgentFiles {
			_ = os.Remove(f)
		}
		res, err := p.MakeAgentFiles()
		if err != nil || !slices.Equal(res.Created, p.AgentFiles) || !slices.Equal(res.Excluded, []string{local}) {
			t.Fatalf("got %+v, %v; want all created, only settings.local.json excluded", res, err)
		}
	}
	// settings.json and .mcp.json are shared files: visible, so their real
	// content is never hidden from git add later.
	st := git(repo, "status", "--porcelain", "--untracked-files=all")
	if strings.Contains(st, "settings.local.json") || !strings.Contains(st, "settings.json") || !strings.Contains(st, ".mcp.json") {
		t.Fatalf("git status:\n%s", st)
	}
	if b, _ := os.ReadFile(filepath.Join(repo, ".git", "info", "exclude")); strings.Count(string(b), "\n") != 1 {
		t.Fatalf("exclude file:\n%s", b)
	}
	// A sibling with a similar name is not caught by the pattern.
	if err := os.WriteFile(local+"2", nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if st := git(repo, "status", "--porcelain", "--untracked-files=all"); !strings.Contains(st, "settings.local.json2") {
		t.Fatalf("pattern too broad, git status:\n%s", st)
	}

	// An exclude file replaced by a link: refused, its target untouched.
	repo2 := t.TempDir()
	git(repo2, "init", "-q")
	target := filepath.Join(t.TempDir(), "bashrc")
	if err := os.WriteFile(target, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	exclude := filepath.Join(repo2, ".git", "info", "exclude")
	_ = os.Remove(exclude)
	if err := os.Symlink(target, exclude); err != nil {
		t.Fatal(err)
	}
	_, local2 := mkClaude(repo2)
	p = Policy{Workdir: repo2, AgentFiles: []string{local2}}
	if res, err := p.MakeAgentFiles(); err == nil || !slices.Equal(res.Created, []string{local2}) || len(res.Excluded) != 0 {
		t.Fatalf("linked exclude: %+v, %v; want created, not excluded, an error", res, err)
	}
	if b, _ := os.ReadFile(target); string(b) != "x\n" {
		t.Fatalf("link target changed: %q", b)
	}
	// A link to a missing file: not created either.
	missing := filepath.Join(t.TempDir(), "new")
	_ = os.Remove(exclude)
	if err := os.Symlink(missing, exclude); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(local2)
	if res, err := p.MakeAgentFiles(); err == nil || len(res.Excluded) != 0 {
		t.Fatalf("dangling exclude link: %+v, %v", res, err)
	}
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("link target created")
	}
	// A line saved with CRLF counts as there; a path with a line break is
	// never written (it would become two patterns).
	_ = os.Remove(exclude)
	if err := os.WriteFile(exclude, []byte("/.claude/settings.local.json \r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(local2)
	if res, err := p.MakeAgentFiles(); err != nil || len(res.Excluded) != 1 {
		t.Fatalf("CRLF exclude: %+v, %v", res, err)
	}
	if b, _ := os.ReadFile(exclude); string(b) != "/.claude/settings.local.json \r\n" {
		t.Fatalf("CRLF line added again: %q", b)
	}
	if err := gitExclude(repo2, gitPattern("a\nb/.claude/settings.json")); err == nil {
		t.Fatal("pattern with a line break written")
	}
	// The agent can write the file: an oversized one is not read in, the
	// line is appended anyway.
	if err := os.WriteFile(exclude, bytes.Repeat([]byte("#\n"), 1<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gitExclude(repo2, "/x"); err != nil {
		t.Fatalf("oversized exclude file: %v", err)
	}
	if b, _ := os.ReadFile(exclude); !bytes.HasSuffix(b, []byte("\n/x\n")) {
		t.Fatalf("oversized exclude file: line not appended")
	}
	if err := gitExclude(repo2, "/x"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(exclude); bytes.Count(b, []byte("/x\n")) != 1 {
		t.Fatalf("oversized exclude file: line appended twice")
	}
	// A hard link (the agent can make one in .git) would take the line to
	// another file: refused, the other file untouched.
	other := filepath.Join(repo2, "notes.txt")
	if err := os.WriteFile(other, []byte("y\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(exclude)
	if err := os.Link(other, exclude); err != nil {
		t.Fatal(err)
	}
	if err := gitExclude(repo2, "/x"); err == nil {
		t.Fatal("line written through a hard link")
	}
	if b, _ := os.ReadFile(other); string(b) != "y\n" {
		t.Fatalf("hard-linked file changed: %q", b)
	}

	// A linked .claude: the file lands in the link's target, which this
	// repo's git never sees; no line in its exclude file.
	repo4 := t.TempDir()
	git(repo4, "init", "-q")
	elsewhere := t.TempDir()
	if err := os.Symlink(elsewhere, filepath.Join(repo4, ".claude")); err != nil {
		t.Fatal(err)
	}
	local4 := filepath.Join(repo4, ".claude", "settings.local.json")
	p = Policy{Workdir: repo4, AgentFiles: []string{local4}}
	if res, err := p.MakeAgentFiles(); err != nil || !slices.Equal(res.Created, []string{local4}) || len(res.Excluded) != 0 {
		t.Fatalf("linked .claude: %+v, %v", res, err)
	}

	// A .git file (worktree, submodule) names a folder the agent may have
	// written: not followed.
	wt := t.TempDir()
	if err := os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: "+filepath.Join(repo2, ".git")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, local3 := mkClaude(wt)
	p = Policy{Workdir: wt, AgentFiles: []string{local3}}
	if res, err := p.MakeAgentFiles(); err != nil || !slices.Equal(res.Created, []string{local3}) || len(res.Excluded) != 0 ||
		!slices.Equal(res.NotExcluded, []string{local3}) {
		t.Fatalf(".git file: %+v, %v; want created and reported as not excluded", res, err)
	}
}

// A failed write leaves no empty file (Claude refuses that too, and later
// runs would keep it); the other files are still created.
func TestMakeAgentFilesContinues(t *testing.T) {
	wd := t.TempDir()
	bad := filepath.Join(wd, "missing", "settings.json")
	good := filepath.Join(wd, "settings.json")
	p := Policy{Workdir: wd, AgentFiles: []string{bad, good}}
	res, err := p.MakeAgentFiles()
	if err == nil || !strings.Contains(err.Error(), bad) || !slices.Equal(res.Created, []string{good}) {
		t.Fatalf("got %+v, %v; want an error for %s and %s created", res, err, bad, good)
	}
}
