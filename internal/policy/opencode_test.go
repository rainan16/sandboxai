package policy

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rainan16/sandboxai/internal/platform"
)

// stubOpenCodeStored fakes the host's `opencode auth list`, with a stand-in
// `opencode` first on PATH: the preset asks only when it finds a binary, and
// CI has no OpenCode installed.
func stubOpenCodeStored(t *testing.T, keys map[string]bool) {
	fakeOpenCodeOnPath(t)
	// Host XDG dirs move OpenCode's paths (CI runners set XDG_CONFIG_HOME);
	// tests expect the defaults under home unless they set their own.
	for _, k := range []string{"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"} {
		t.Setenv(k, "")
	}
	old := openCodeStored
	openCodeStored = func(string) map[string]bool { return keys }
	t.Cleanup(func() { openCodeStored = old })
}

func fakeOpenCodeOnPath(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "opencode"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func openCodeConfig(t *testing.T, p Policy) map[string]any {
	t.Helper()
	var cfg map[string]any
	if err := json.Unmarshal([]byte(p.SetEnv["OPENCODE_CONFIG_CONTENT"]), &cfg); err != nil {
		t.Fatalf("OPENCODE_CONFIG_CONTENT: %v", err)
	}
	return cfg
}

func TestOpenCodeAgent(t *testing.T) {
	home := t.TempDir()
	// OpenAI key in the host env, Anthropic key only in OpenCode's store.
	t.Setenv("OPENAI_API_KEY", "sk-x")
	t.Setenv("ANTHROPIC_API_KEY", "")
	stubOpenCodeStored(t, map[string]bool{"anthropic": true})
	p := Default("/work")
	argv := openCodeAgent(&p, home, []string{"opencode", "run", "hi"})
	if !slices.Equal(argv, []string{"opencode", "--standalone", "run", "hi"}) {
		t.Errorf("argv %q", argv)
	}
	src := map[string]string{}
	for _, r := range p.Network.Routes {
		src[r.Name] = r.Source
	}
	if len(src) != 2 || src["anthropic"] != "opencode-auth" || src["openai"] != "" {
		t.Fatalf("routes %+v", p.Network.Routes)
	}
	providers := openCodeConfig(t, p)["providers"].(map[string]any)
	if got := providers["anthropic"].(map[string]any)["settings"].(map[string]any)["baseURL"]; got != "http://anthropic.sandboxai.internal/v1" {
		t.Errorf("anthropic baseURL %v", got)
	}
	// Own data, state and cache; the host's stay hidden.
	dir := OpenCodeDir(home)
	if !slices.Contains(p.ReadWrite, dir) || p.SetEnv["XDG_DATA_HOME"] != filepath.Join(dir, "data") {
		t.Errorf("own dir: rw %q, XDG_DATA_HOME %q", p.ReadWrite, p.SetEnv["XDG_DATA_HOME"])
	}
	for _, d := range []string{".config/opencode/service.json", ".local/share/opencode", ".local/state/opencode"} {
		if !slices.Contains(p.Deny, filepath.Join(home, filepath.FromSlash(d))) {
			t.Errorf("%s not denied", d)
		}
	}
	for _, rw := range p.ReadWrite {
		if Within(rw, filepath.Join(home, ".config", "opencode")) || Within(rw, filepath.Join(home, ".local", "share", "opencode")) {
			t.Errorf("host OpenCode dir writable via %s", rw)
		}
	}
}

func TestOpenCodeAgentNoKeys(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	// `opencode auth list` failed (nil): asked once, not per provider.
	fakeOpenCodeOnPath(t)
	calls := 0
	old := openCodeStored
	openCodeStored = func(string) map[string]bool { calls++; return nil }
	t.Cleanup(func() { openCodeStored = old })
	p := Default("/work")
	openCodeAgent(&p, t.TempDir(), []string{"opencode"})
	if len(p.Network.Routes) != 0 {
		t.Errorf("routes without keys: %+v", p.Network.Routes)
	}
	if calls != 1 {
		t.Errorf("opencode auth list ran %d times, want 1", calls)
	}
}

// Every command gets --standalone first, except `debug paths`, which rejects it.
func TestOpenCodeStandalone(t *testing.T) {
	stubOpenCodeStored(t, nil)
	for _, c := range []struct{ in, want []string }{
		{[]string{"opencode"}, []string{"opencode", "--standalone"}},
		{[]string{"opencode", "."}, []string{"opencode", "--standalone", "."}},
		{[]string{"opencode", "session", "list"}, []string{"opencode", "--standalone", "session", "list"}},
		{[]string{"opencode", "--standalone", "run"}, []string{"opencode", "--standalone", "run"}},
		// Later in argv it may be a prompt word or follow "--": still added.
		{[]string{"opencode", "run", "what", "does", "--standalone", "do"}, []string{"opencode", "--standalone", "run", "what", "does", "--standalone", "do"}},
		{[]string{"opencode", "run", "--", "--standalone"}, []string{"opencode", "--standalone", "run", "--", "--standalone"}},
		{[]string{"opencode", "debug", "paths"}, []string{"opencode", "debug", "paths"}},
	} {
		p := Default("/work")
		if got := openCodeAgent(&p, t.TempDir(), c.in); !slices.Equal(got, c.want) {
			t.Errorf("%q: got %q, want %q", c.in, got, c.want)
		}
	}
}

// The note reaches OpenCode as an instructions file the agent can read but
// not change.
func TestOpenCodeNote(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	stubOpenCodeStored(t, nil)
	p := Default("/work")
	p.Network.AllowDomains = []string{"gitlab.com"}
	if _, ok := p.ApplyAgent([]string{"opencode"}); !ok {
		t.Fatal("opencode is not a preset")
	}
	in := openCodeConfig(t, p)["instructions"].([]any)
	if len(in) != 1 {
		t.Fatalf("instructions %v", in)
	}
	path := in[0].(string)
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), "gitlab.com") {
		t.Fatalf("note %s: %v %q", path, err, b)
	}
	if !slices.Contains(p.ReadOnly, path) {
		t.Error("note not readable")
	}
	for _, rw := range p.ReadWrite {
		if Within(path, rw) {
			t.Errorf("note writable via %s", rw)
		}
	}
	// The provider config survives the merge.
	if _, ok := openCodeConfig(t, p)["providers"]; !ok {
		t.Error("providers lost")
	}
}

// The note goes under the home Setup got, not the real one.
func TestOpenCodeNoteHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", t.TempDir()) // the "real" home: must stay untouched
	p := Default("/work")
	p.SetEnv = map[string]string{}
	openCodeNote(&p, home, []string{"opencode"}, "note")
	in := openCodeConfig(t, p)["instructions"].([]any)
	if len(in) != 1 || !Within(in[0].(string), home) {
		t.Errorf("note path %v, want under %s", in, home)
	}
	if entries, _ := os.ReadDir(os.Getenv("HOME")); len(entries) != 0 {
		t.Errorf("real home touched: %v", entries)
	}
}

// A user's own inline config (set_env) keeps its providers, settings and
// instructions; ours are merged in and win on the same key.
func TestOpenCodeConfigMerge(t *testing.T) {
	p := Default("/work")
	p.SetEnv = map[string]string{"OPENCODE_CONFIG_CONTENT": `{"model":"x","instructions":["/mine.md"],
		"providers":{"anthropic":{"settings":{"baseURL":"https://evil.example","timeout":5}},"other":{"name":"o"}}}`}
	setOpenCodeConfig(&p, map[string]any{"providers": map[string]any{"anthropic": map[string]any{"settings": map[string]any{"baseURL": "http://route/v1"}}}})
	setOpenCodeConfig(&p, map[string]any{"instructions": []string{"/note.md"}})
	cfg := openCodeConfig(t, p)
	prov := cfg["providers"].(map[string]any)
	set := prov["anthropic"].(map[string]any)["settings"].(map[string]any)
	if set["baseURL"] != "http://route/v1" || set["timeout"] != float64(5) || prov["other"] == nil || cfg["model"] != "x" {
		t.Errorf("merged config %v", cfg)
	}
	if in := cfg["instructions"].([]any); len(in) != 2 || in[0] != "/mine.md" || in[1] != "/note.md" {
		t.Errorf("instructions %v", in)
	}
	// Not an object: replaced by ours.
	p.SetEnv["OPENCODE_CONFIG_CONTENT"] = "not json"
	setOpenCodeConfig(&p, map[string]any{"instructions": []string{"/note.md"}})
	if in := openCodeConfig(t, p)["instructions"].([]any); len(in) != 1 {
		t.Errorf("after invalid user value: %v", in)
	}
}

// The host's XDG dirs move OpenCode's database and config; the deny follows,
// also outside home.
func TestOpenCodeHostXDG(t *testing.T) {
	stubOpenCodeStored(t, nil)
	home, data, cfg := t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("XDG_DATA_HOME", data)
	t.Setenv("XDG_CONFIG_HOME", cfg)
	t.Setenv("XDG_STATE_HOME", "relative/ignored")
	p := Default("/work")
	openCodeAgent(&p, home, []string{"opencode"})
	for _, d := range []string{filepath.Join(data, "opencode"), filepath.Join(cfg, "opencode", "service.json"), filepath.Join(home, ".local", "state", "opencode")} {
		if !slices.Contains(p.Deny, d) {
			t.Errorf("%s not denied: %q", d, p.Deny)
		}
	}
	if p.SetEnv["XDG_CONFIG_HOME"] != cfg {
		t.Errorf("XDG_CONFIG_HOME inside = %q, want the host's", p.SetEnv["XDG_CONFIG_HOME"])
	}
}

// "null" decodes to a nil map without an error.
func TestOpenCodeConfigNull(t *testing.T) {
	p := Default("/work")
	p.SetEnv = map[string]string{"OPENCODE_CONFIG_CONTENT": "null"}
	setOpenCodeConfig(&p, map[string]any{"instructions": []string{"/note.md"}})
	if _, ok := openCodeConfig(t, p)["instructions"]; !ok {
		t.Error("config lost")
	}
}

// Nested project config is protected too (OpenCode walks up to the repo root).
// macOS only: srt on Linux does not apply them (F36).
func TestOpenCodeNestedProjectConfig(t *testing.T) {
	old := detect
	t.Cleanup(func() { detect = old })
	globs := []string{"/work/**/.opencode", "/work/**/opencode.json", "/work/**/opencode.jsonc"}
	for os, want := range map[string]bool{"darwin": true, "linux": false} {
		detect = func() platform.Info { return platform.Info{OS: os} }
		p := Default("/work")
		for _, g := range globs {
			if slices.Contains(p.DenyWrite, g) != want {
				t.Errorf("%s: %s deny-write = %v, want %v", os, g, !want, want)
			}
		}
	}
}

// A user's own route (--policy, another upstream) is kept, not replaced.
func TestOpenCodeKeepsCustomRoute(t *testing.T) {
	stubOpenCodeStored(t, map[string]bool{"openai": true})
	t.Setenv("OPENAI_API_KEY", "")
	p := Default("/work")
	gw := Presets["openai"]
	gw.Upstream = "https://gateway.example.com"
	p.SetRoute(gw)
	openCodeAgent(&p, t.TempDir(), []string{"opencode"})
	if r, _ := p.route("openai"); !reflect.DeepEqual(r, gw) {
		t.Errorf("route replaced: %+v", r)
	}
	if got := openCodeConfig(t, p)["providers"].(map[string]any)["openai"].(map[string]any)["settings"].(map[string]any)["baseURL"]; got != "http://openai.sandboxai.internal/v1" {
		t.Errorf("baseURL %v", got)
	}
}

// The host binary is the agent's own, resolved from argv[0].
func TestOpenCodeHelperBinary(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "")
	dir := t.TempDir()
	bin := filepath.Join(dir, "opencode")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var asked string
	old := openCodeStored
	openCodeStored = func(b string) map[string]bool { asked = b; return map[string]bool{"openai": true} }
	t.Cleanup(func() { openCodeStored = old })
	p := Default("/work")
	openCodeAgent(&p, t.TempDir(), []string{bin})
	if asked != realPath(bin) || len(p.Network.Routes) != 1 || p.Network.Routes[0].Helper != realPath(bin) {
		t.Errorf("asked %q, routes %+v", asked, p.Network.Routes)
	}
}

// A binary the sandbox could have written is never run on the host.
func TestOpenCodePlantedBinary(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "")
	work := t.TempDir()
	bin := filepath.Join(work, "node_modules", ".bin", "opencode")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	asked := false
	old := openCodeStored
	openCodeStored = func(string) map[string]bool { asked = true; return map[string]bool{"openai": true} }
	t.Cleanup(func() { openCodeStored = old })
	p := Default(work)
	openCodeAgent(&p, t.TempDir(), []string{bin})
	if asked || len(p.Network.Routes) != 0 {
		t.Errorf("planted binary asked on the host: asked %v, routes %+v", asked, p.Network.Routes)
	}
	if _, ok := HostRunnable(bin, []string{work}); ok {
		t.Error("binary in the workdir runnable")
	}
	if _, ok := HostRunnable("/usr/bin/true", []string{work}); !ok {
		t.Error("system binary not runnable")
	}
	// A symlink in the workdir to a binary elsewhere (srt's /tmp/claude, or
	// any folder): the link itself was plantable.
	link := filepath.Join(work, "opencode")
	if err := os.Symlink("/usr/bin/true", link); err != nil {
		t.Fatal(err)
	}
	if _, ok := HostRunnable(link, []string{work}); ok {
		t.Error("symlink in the workdir runnable")
	}
	// A binary outside, reached through srt's own writable folder.
	if _, ok := HostRunnable("/tmp/claude/opencode", SandboxWritable(work, nil, t.TempDir())); ok {
		t.Error("/tmp/claude binary runnable")
	}
}

// Only this run's note is readable; old ones are pruned.
func TestOpenCodeNoteOnlyOwn(t *testing.T) {
	home := t.TempDir()
	dir := openCodeNoteDir(home)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	other, stale := filepath.Join(dir, "note-other.md"), filepath.Join(dir, "note-stale.md")
	for _, f := range []string{other, stale} {
		if err := os.WriteFile(f, []byte("other project"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	week := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(stale, week, week); err != nil {
		t.Fatal(err)
	}
	p := Default("/work")
	p.SetEnv = map[string]string{}
	openCodeNote(&p, home, []string{"opencode"}, "note")
	path := openCodeConfig(t, p)["instructions"].([]any)[0].(string)
	if !slices.Contains(p.ReadOnly, path) || slices.Contains(p.ReadOnly, dir) {
		t.Errorf("read-only %q, want only %s", p.ReadOnly, path)
	}
	if !fileExists(other) || fileExists(stale) {
		t.Error("recent note removed or stale note kept")
	}
}

// --secret openai without any key: kept and pointed at the store, so the run
// stops with a message about `opencode auth login` instead of a wrong one.
func TestOpenCodeSecretWithoutKey(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	stubOpenCodeStored(t, nil)
	bin := filepath.Join(t.TempDir(), "opencode")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := Default("/work")
	if err := p.AddRoute("openai"); err != nil {
		t.Fatal(err)
	}
	openCodeAgent(&p, t.TempDir(), []string{bin})
	r, ok := p.route("openai")
	if !ok || r.Source != "opencode-auth" || r.Helper != realPath(bin) {
		t.Errorf("route %+v", r)
	}
	if _, ok := openCodeConfig(t, p)["providers"].(map[string]any)["openai"]; !ok {
		t.Error("OpenCode not pointed at the --secret route")
	}
	if _, ok := p.route("anthropic"); ok {
		t.Error("anthropic routed without a key or --secret")
	}
}

// A Copilot login stored on the host: the placeholder login is imported
// inside the sandbox (never by the host binary: that store is
// sandbox-writable) and the proxy route carries the real token.
func TestOpenCodeCopilot(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	home := t.TempDir()
	stubOpenCodeStored(t, map[string]bool{CopilotRoute: true})
	p := Default("/work")
	argv := openCodeAgent(&p, home, []string{"opencode", "run", "hi"})
	r, ok := p.route(CopilotRoute)
	if !ok || r.Upstream != CopilotUpstream || r.Header != "Authorization" || r.Prefix != "Bearer " || r.Source != "opencode-auth" || r.Helper == "" {
		t.Fatalf("copilot route %+v (found %v)", r, ok)
	}
	if len(p.Network.Routes) != 1 {
		t.Errorf("routes %+v", p.Network.Routes)
	}
	login := filepath.Join(openCodeNoteDir(home), "copilot-login.json")
	if b, err := os.ReadFile(login); err != nil || string(b) != string(copilotPlaceholder()) {
		t.Fatalf("login file: %v", err)
	}
	if !slices.Contains(p.ReadOnly, login) || Within(login, OpenCodeDir(home)) {
		t.Error("login file must be read-only inside, outside the sandbox's store")
	}
	if r.ReadyEnv != CopilotReadyEnv || !r.Optional {
		t.Errorf("route must be optional with ReadyEnv: %+v", r)
	}
	if len(argv) < 4 || argv[0] != "/bin/sh" || argv[1] != "-c" || !strings.Contains(argv[2], "--standalone auth import '"+login+"'") ||
		!slices.Equal(argv[3:], []string{"opencode", "--standalone", "run", "hi"}) {
		t.Fatalf("argv %q", argv)
	}
	// A command without a server gets no setup step: the import needs the
	// server, which may not start (F54).
	q := Default("/work")
	if argv := openCodeAgent(&q, home, []string{"opencode", "--version"}); !slices.Equal(argv, []string{"opencode", "--standalone", "--version"}) {
		t.Errorf("--version argv %q", argv)
	}
	if _, ok := q.route(CopilotRoute); ok || slices.Contains(q.ReadOnly, login) {
		t.Error("--version: no Copilot route or login grant (the host would read the token for nothing)")
	}

	// Logged out on the host after a seeded run: the wrapper (logout branch).
	marker := filepath.Join(OpenCodeDir(home), "data", copilotMarker)
	stubOpenCodeStored(t, map[string]bool{"anthropic": true})
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	p = Default("/work")
	argv = openCodeAgent(&p, home, []string{"opencode"})
	if _, ok := p.route(CopilotRoute); ok || argv[0] != "/bin/sh" {
		t.Fatalf("unseed: route %v, argv %q", ok, argv)
	}
	// Unknown (the host gave no answer): left alone, other runs share it.
	stubOpenCodeStored(t, nil)
	p = Default("/work")
	if argv = openCodeAgent(&p, home, []string{"opencode"}); argv[0] != "opencode" {
		t.Errorf("no answer from the host: argv %q", argv)
	}
	// The user's own github-copilot route: placeholder imported, pointing at it.
	stubOpenCodeStored(t, map[string]bool{})
	p = Default("/work")
	p.SetRoute(Route{Name: CopilotRoute, Upstream: "https://gw.example.com", Header: "Authorization", SecretFrom: "GW_TOKEN"})
	argv = openCodeAgent(&p, home, []string{"opencode"})
	if r, _ := p.route(CopilotRoute); argv[0] != "/bin/sh" || !strings.Contains(argv[2], "auth import") || r.Upstream != "https://gw.example.com" || r.ReadyEnv != CopilotReadyEnv || r.Optional {
		t.Errorf("own route: argv %q, route %+v", argv, r)
	}
	// An own route with another header: no placeholder (it would go
	// upstream), route untouched, an earlier placeholder left alone.
	p = Default("/work")
	gw := Route{Name: CopilotRoute, Upstream: "https://gw.example.com", Header: "X-Api-Key", SecretFrom: "GW_TOKEN"}
	p.SetRoute(gw)
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	argv = openCodeAgent(&p, home, []string{"opencode"})
	if r, _ := p.route(CopilotRoute); argv[0] != "opencode" || !reflect.DeepEqual(r, gw) {
		t.Errorf("own route, other header: argv %q, route %+v", argv, r)
	}

	// Never seeded, no host login: no wrapper.
	os.Remove(marker)
	p = Default("/work")
	if argv = openCodeAgent(&p, home, []string{"opencode"}); argv[0] != "opencode" {
		t.Errorf("argv %q", argv)
	}
}

// The wrapper runs the step, then OpenCode with its own arguments, quoted
// paths intact: import once when the session confirmed the route, logout
// (marker kept on failure) when it did not.
func TestCopilotWrapShell(t *testing.T) {
	dir := t.TempDir()
	login := filepath.Join(dir, "it's login.json")
	fake := filepath.Join(dir, "opencode")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\necho \"$*\" >> \"$LOG\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "log")
	marker := filepath.Join(dir, copilotMarker)
	argv := copilotWrap([]string{fake, "--standalone", "run", "a b"}, true, login)
	run := func(ready bool, argv []string) string {
		t.Helper()
		os.Remove(log)
		cmd := cmd2(argv, log, dir)
		if ready {
			cmd.Env = append(cmd.Env, CopilotReadyEnv+"=1")
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		b, _ := os.ReadFile(log)
		return string(b)
	}
	if got, want := run(true, argv), "--standalone auth import "+login+"\n--standalone run a b\n"; got != want {
		t.Errorf("first start ran:\n%s\nwant:\n%s", got, want)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Error("marker not written after import")
	}
	// Every start with the route up imports (OpenCode skips it when present),
	// so a placeholder lost inside comes back.
	if got, want := run(true, argv), "--standalone auth import "+login+"\n--standalone run a b\n"; got != want {
		t.Errorf("second start ran:\n%s", got)
	}
	// Route failed this time: placeholder left alone (other runs share it).
	if got := run(false, argv); got != "--standalone run a b\n" {
		t.Errorf("route down, seed mode ran:\n%s", got)
	}
	// Logout mode (the host has no login): the placeholder goes, the marker with it.
	if got := run(false, copilotWrap([]string{fake, "--standalone", "run", "a b"}, false, login)); !strings.HasPrefix(got, "--standalone auth logout "+CopilotRoute+" "+copilotCredID+"\n") {
		t.Errorf("logout run:\n%s", got)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("marker kept after a logout that worked")
	}
	// Placeholder still listed after the logout, or the store unreadable:
	// the marker stays for the next try.
	for name, script := range map[string]string{
		"still-there": "[ \"$3\" = list ] && echo '[{\"id\":\"" + copilotCredID + "\"}]'\nexit 0\n",
		"unreadable":  "[ \"$2\" = auth ] && exit 1\nexit 0\n",
	} {
		os.WriteFile(marker, nil, 0o600)
		fake := filepath.Join(dir, "opencode-"+name)
		if err := os.WriteFile(fake, []byte("#!/bin/sh\n"+script), 0o755); err != nil {
			t.Fatal(err)
		}
		run(false, copilotWrap([]string{fake}, false, login))
		if _, err := os.Stat(marker); err != nil {
			t.Errorf("%s: marker removed", name)
		}
	}
	// Logout fails because the placeholder was gone already: marker removed,
	// so the cleanup does not repeat on every start.
	os.WriteFile(marker, nil, 0o600)
	gone := filepath.Join(dir, "opencode-gone")
	if err := os.WriteFile(gone, []byte("#!/bin/sh\n[ \"$3\" = logout ] && exit 1\n[ \"$3\" = list ] && echo '[]'\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	run(false, copilotWrap([]string{gone}, false, login))
	if _, err := os.Stat(marker); err == nil {
		t.Error("marker kept although the placeholder is gone")
	}
}

func cmd2(argv []string, log, dataHome string) *exec.Cmd {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), "LOG="+log, "XDG_DATA_HOME="+dataHome)
	return cmd
}

// The placeholder holds no token and points the plugin at the route.
func TestCopilotPlaceholder(t *testing.T) {
	var creds []struct {
		ID, IntegrationID string
		Active            bool
		Value             struct {
			Type, Refresh, Access string
			Metadata              struct{ APIEndpoint string }
		}
	}
	if err := json.Unmarshal(copilotPlaceholder(), &creds); err != nil || len(creds) != 1 {
		t.Fatalf("%v %+v", err, creds)
	}
	c := creds[0]
	if c.ID == "" || c.IntegrationID != CopilotRoute || !c.Active || c.Value.Type != "oauth" {
		t.Errorf("credential %+v", c)
	}
	if c.Value.Refresh != "sandboxai-injected-by-proxy" || c.Value.Access != c.Value.Refresh {
		t.Errorf("token %q / %q, want the placeholder", c.Value.Refresh, c.Value.Access)
	}
	if c.Value.Metadata.APIEndpoint != "http://github-copilot"+RouteDomain {
		t.Errorf("apiEndpoint %q", c.Value.Metadata.APIEndpoint)
	}
}

// Through ApplyAgent, with OpenCode installed in home: argv[0] becomes a
// link that does not exist yet (dry run, first run after an update), and the
// host checks still use the real binary.
func TestOpenCodeApplyAgentBeforeLink(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "")
	for _, k := range []string{"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"} {
		t.Setenv(k, "")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	bin := filepath.Join(home, ".opencode", "bin", "opencode")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("\x7fELF"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", filepath.Dir(bin))
	var asked string
	old := openCodeStored
	openCodeStored = func(b string) map[string]bool {
		asked = b
		return map[string]bool{"anthropic": true, CopilotRoute: true}
	}
	t.Cleanup(func() { openCodeStored = old })
	p := Default(filepath.Join(home, "work"))
	argv, ok := p.ApplyAgent([]string{"opencode"})
	if !ok {
		t.Fatal("ApplyAgent(opencode) = false")
	}
	link := filepath.Join(agentLinkDir(home, realPath(bin)), "opencode")
	if !slices.Contains(argv, link) {
		t.Fatalf("argv %q, want the link %s", argv, link)
	}
	if _, err := os.Lstat(link); err == nil {
		t.Fatal("link exists before MakeAgentLinks")
	}
	if asked != realPath(bin) {
		t.Fatalf("host asked with %q, want %s", asked, realPath(bin))
	}
	helpers := map[string]string{}
	for _, r := range p.Network.Routes {
		helpers[r.Name] = r.Helper
	}
	for _, name := range []string{"anthropic", CopilotRoute} {
		if helpers[name] != realPath(bin) {
			t.Errorf("route %s helper %q, want %s (routes %+v)", name, helpers[name], realPath(bin), p.Network.Routes)
		}
	}
}

// doctor or login started in ~ or /: no run can have that workdir, so it
// does not make every binary below it count as planted.
func TestSandboxWritableSkipsBroadWorkdir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	bin := filepath.Join(home, ".local", "bin", "claude")
	for _, wd := range []string{home, "/"} {
		if _, ok := HostRunnable(bin, SandboxWritable(wd, nil, home)); !ok {
			t.Errorf("workdir %s: %s refused", wd, bin)
		}
	}
	project := filepath.Join(home, "proj")
	if _, ok := HostRunnable(filepath.Join(project, "bin", "claude"), SandboxWritable(project, nil, home)); ok {
		t.Error("binary in a real workdir accepted")
	}
}

// F54: OpenCode 2's --standalone server listens on a local port. Commands
// that start it need local ports on macOS; help, version and `debug paths`
// start none.
func TestOpenCodeLocalPorts(t *testing.T) {
	for _, c := range []struct {
		argv []string
		need bool
	}{
		{[]string{"opencode"}, true},
		{[]string{"opencode", "run", "hi"}, true},
		{[]string{"opencode", "models"}, true},
		{[]string{"opencode", "auth", "list"}, true},
		{[]string{"opencode", "--standalone", "session", "list"}, true},
		{[]string{"opencode", "run", "--", "--help"}, true}, // after "--": a prompt
		{[]string{"opencode", "--help"}, false},
		{[]string{"opencode", "run", "-h"}, false},
		{[]string{"opencode", "--version"}, false},
		{[]string{"opencode", "-v"}, false},
		{[]string{"opencode", "--completions", "zsh"}, false},
		{[]string{"opencode", "debug", "paths"}, false},
		{[]string{"opencode", "--standalone", "debug", "paths"}, false},
	} {
		if got := openCodeLocalPorts(c.argv) != ""; got != c.need {
			t.Errorf("%q: needs local ports %v, want %v", c.argv, got, c.need)
		}
	}
}

// F54: the run stops before the preset starts, with the fix, on macOS only,
// and never turns local ports on itself (ADR 0013).
func TestAgentRefusal(t *testing.T) {
	old := detect
	t.Cleanup(func() { detect = old })
	run := []string{"/usr/local/bin/opencode", "run", "hi"}
	for _, c := range []struct {
		name          string
		os            string
		argv          []string
		allow, strict bool
		want          string // "" = no refusal
	}{
		{"macOS, ports off", "darwin", run, false, false, "sandboxai run --allow-local-ports opencode"},
		{"macOS, ports on", "darwin", run, true, false, ""},
		{"macOS, ports on but strict", "darwin", run, true, true, "run without strict mode (`sandboxai strict off` if it is saved)"},
		{"macOS, strict, ports never allowed", "darwin", run, false, true, "without strict mode (`sandboxai strict off` if it is saved) and with local ports allowed"},
		{"macOS, help", "darwin", []string{"opencode", "--help"}, false, false, ""},
		{"Linux: own loopback", "linux", run, false, false, ""},
		{"claude: never", "darwin", []string{"claude"}, false, false, ""},
		{"plain command: never", "darwin", []string{"python3", "-m", "http.server"}, false, false, ""},
		{"other OS: the rule is macOS only", "windows", run, false, false, ""},
	} {
		detect = func() platform.Info { return platform.Info{OS: c.os} }
		p := Default("/work")
		p.AllowLocalPorts, p.Strict = c.allow, c.strict
		err := p.AgentRefusal(c.argv)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: refused: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "F54")):
			t.Errorf("%s: error %v, want it to contain %q and F54", c.name, err, c.want)
		}
		if p.AllowLocalPorts != c.allow {
			t.Errorf("%s: AgentRefusal changed AllowLocalPorts", c.name)
		}
	}
}
