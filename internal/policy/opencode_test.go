package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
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
		if within(rw, filepath.Join(home, ".config", "opencode")) || within(rw, filepath.Join(home, ".local", "share", "opencode")) {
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
		if within(path, rw) {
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
	if len(in) != 1 || !within(in[0].(string), home) {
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
	if r, _ := p.route("openai"); r != gw {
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
