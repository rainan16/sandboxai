package policy

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type claudeConfigFixture struct {
	t         *testing.T
	home      string
	host, own string
}

func newClaudeConfigFixture(t *testing.T) *claudeConfigFixture {
	home := t.TempDir()
	return &claudeConfigFixture{t, home, filepath.Join(home, ".claude.json"), filepath.Join(home, ".claude", ".claude.json")}
}

func (f *claudeConfigFixture) writeHost(s string) {
	f.t.Helper()
	if err := os.WriteFile(f.host, []byte(s), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *claudeConfigFixture) read() map[string]any {
	f.t.Helper()
	var m map[string]any
	b, err := os.ReadFile(f.own)
	if err != nil || json.Unmarshal(b, &m) != nil {
		f.t.Fatalf("own config: %q %v", b, err)
	}
	return m
}

// servers returns the sandbox's MCP servers for a scope ("" = user).
func (f *claudeConfigFixture) servers(scope string) map[string]any {
	f.t.Helper()
	m := f.read()
	if scope != "" {
		p, _ := m["projects"].(map[string]any)[scope].(map[string]any)
		m = p
	}
	s, _ := m["mcpServers"].(map[string]any)
	return s
}

func TestSyncClaudeConfig(t *testing.T) {
	f := newClaudeConfigFixture(t)

	// First run: full copy.
	f.writeHost(`{"numStartups":1,"projects":{"/p":{"hasTrustDialogAccepted":true}}}`)
	syncClaudeConfig(f.home)
	if m := f.read(); m["numStartups"] != 1.0 || m["projects"] == nil {
		t.Fatalf("seed: %v", m)
	}

	// Later runs: only host-owned keys follow the host.
	f.writeHost(`{"numStartups":9,"projects":{},"oauthAccount":{"emailAddress":"new"},"cachedGrowthBookFeatures":{"f":true},"modelAccessCache":{"m":1}}`)
	syncClaudeConfig(f.home)
	m := f.read()
	if m["numStartups"] != 1.0 || len(m["projects"].(map[string]any)) != 1 {
		t.Fatalf("sandbox-owned keys overwritten: %v", m)
	}
	if m["oauthAccount"].(map[string]any)["emailAddress"] != "new" || m["cachedGrowthBookFeatures"] == nil || m["modelAccessCache"] == nil {
		t.Fatalf("host-owned keys not refreshed: %v", m)
	}

	// A sandboxed session holding the lock: skip, do not wait.
	f.writeHost(`{"oauthAccount":{"emailAddress":"newer"}}`)
	if err := os.Mkdir(f.own+".lock", 0o700); err != nil {
		t.Fatal(err)
	}
	syncClaudeConfig(f.home)
	if f.read()["oauthAccount"].(map[string]any)["emailAddress"] != "new" {
		t.Fatal("refreshed while locked")
	}
	if err := os.Remove(f.own + ".lock"); err != nil {
		t.Fatal(err)
	}
	syncClaudeConfig(f.home)
	if f.read()["oauthAccount"].(map[string]any)["emailAddress"] != "newer" {
		t.Fatal("not refreshed after unlock")
	}
	if _, err := os.Stat(f.own + ".lock"); err == nil {
		t.Fatal("lock left behind")
	}
}

func TestSyncMCP(t *testing.T) {
	f := newClaudeConfigFixture(t)
	const plain = `{"type":"http","url":"https://mcp.example.com"}`
	const withEnv = `{"command":"gh-mcp","env":{"GITHUB_TOKEN":"ghp_secret"}}`
	const withHeaders = `{"type":"http","url":"https://x","headers":{"Authorization":"Bearer s"}}`

	// First run: servers without secrets come along, user and project scope;
	// a remote server with headers comes along without them, via a route.
	f.writeHost(`{"mcpServers":{"a":` + plain + `,"gh":` + withEnv + `},
		"projects":{"/p":{"hasTrustDialogAccepted":true,"mcpServers":{"pa":` + plain + `,"ph":` + withHeaders + `}}}}`)
	routes := syncClaudeConfig(f.home)
	if s := f.servers(""); s["a"] == nil || s["gh"] != nil {
		t.Fatalf("user scope after seed: %v", s)
	}
	ph, _ := f.servers("/p")["ph"].(map[string]any)
	if f.servers("/p")["pa"] == nil || len(routes) != 1 || ph["headers"] != nil ||
		ph["url"] != "http://"+routes[0].Name+RouteDomain || routes[0].Upstream != "https://x" ||
		routes[0].Source != "claude-mcp" || routes[0].MCPScope != "/p" || routes[0].MCPServer != "ph" {
		t.Fatalf("project scope after seed: %v, routes %+v", f.servers("/p"), routes)
	}
	if b, _ := os.ReadFile(f.own); bytes.Contains(b, []byte("ghp_secret")) || bytes.Contains(b, []byte("Bearer s")) {
		t.Fatal("secret reached the sandbox config")
	}

	// Inside, the agent adds its own server.
	m := f.read()
	m["mcpServers"].(map[string]any)["mine"] = map[string]any{"command": "x"}
	b, _ := json.Marshal(m)
	if err := os.WriteFile(f.own, b, 0o600); err != nil {
		t.Fatal(err)
	}

	// Host removes a, adds b, changes pa; a new project gets a server.
	const plain2 = `{"type":"http","url":"https://mcp2.example.com"}`
	f.writeHost(`{"mcpServers":{"b":` + plain + `},
		"projects":{"/p":{"mcpServers":{"pa":` + plain2 + `}},"/q":{"mcpServers":{"qa":` + plain + `}}}}`)
	syncClaudeConfig(f.home)
	s := f.servers("")
	if s["a"] != nil || s["b"] == nil || s["mine"] == nil {
		t.Fatalf("user scope after host change: %v", s)
	}
	if s := f.servers("/p"); s["pa"].(map[string]any)["url"] != "https://mcp2.example.com" {
		t.Fatalf("project server not updated: %v", s)
	}
	if s := f.servers("/q"); s["qa"] == nil {
		t.Fatalf("new project scope missing: %v", s)
	}
	if f.read()["projects"].(map[string]any)["/p"].(map[string]any)["hasTrustDialogAccepted"] != true {
		t.Fatal("project trust in the sandbox lost")
	}

	// Host name clash with an inside server: host wins.
	f.writeHost(`{"mcpServers":{"b":` + plain + `,"mine":` + plain2 + `}}`)
	syncClaudeConfig(f.home)
	if s := f.servers(""); s["mine"].(map[string]any)["url"] != "https://mcp2.example.com" {
		t.Fatalf("host entry did not win: %v", s)
	}
}

func TestSyncMCPMigratesOldSeed(t *testing.T) {
	// A sandbox copy seeded before MCP sync existed holds host servers as they
	// were, secrets included; the first sync must remove those.
	f := newClaudeConfigFixture(t)
	const withEnv = `{"command":"gh-mcp","env":{"GITHUB_TOKEN":"ghp_secret"}}`
	f.writeHost(`{"mcpServers":{"gh":` + withEnv + `}}`)
	if err := os.MkdirAll(filepath.Dir(f.own), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.own, []byte(`{"mcpServers":{"gh":`+withEnv+`,"mine":{"command":"x"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	syncClaudeConfig(f.home)
	if s := f.servers(""); s["gh"] != nil || s["mine"] == nil {
		t.Fatalf("after migration: %v", s)
	}
}

func TestSyncMCPRemovesAfterNoopFirstSync(t *testing.T) {
	// Old seed identical to the host: the first sync changes nothing in the
	// config but must still record the server, so a later host removal reaches the sandbox.
	f := newClaudeConfigFixture(t)
	const plain = `{"type":"http","url":"https://mcp.example.com"}`
	f.writeHost(`{"mcpServers":{"a":` + plain + `}}`)
	if err := os.MkdirAll(filepath.Dir(f.own), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.own, []byte(`{"mcpServers":{"a":`+plain+`}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	syncClaudeConfig(f.home)
	f.writeHost(`{"mcpServers":{}}`)
	syncClaudeConfig(f.home)
	if s := f.servers(""); s["a"] != nil {
		t.Fatalf("removed host server still inside: %v", s)
	}
}

func TestMCPRoute(t *testing.T) {
	r, entry, ok := mcpRoute("", "s", json.RawMessage(`{"type":"sse","url":"https://mcp.example.com:8443/v1/sse?team=a","headers":{"X-Key":"k"}}`))
	if !ok || r.Upstream != "https://mcp.example.com:8443" {
		t.Fatalf("route %+v ok=%v", r, ok)
	}
	var e map[string]any
	_ = json.Unmarshal(entry, &e)
	if e["url"] != "http://"+r.Name+RouteDomain+"/v1/sse?team=a" || e["headers"] != nil || e["type"] != "sse" {
		t.Fatalf("entry %v", e)
	}
	if again, _, _ := mcpRoute("", "s", json.RawMessage(`{"type":"http","url":"https://other","headers":{"a":"b"}}`)); again.Name != r.Name {
		t.Fatal("route name must depend only on scope and server name")
	}
	if other, _, _ := mcpRoute("/p", "s", json.RawMessage(`{"type":"http","url":"https://other","headers":{"a":"b"}}`)); other.Name == r.Name {
		t.Fatal("same name in another scope must get another route")
	}
	for _, bad := range []string{
		`{"type":"http","url":"https://x"}`,                                     // no headers: copied as is
		`{"type":"http","url":"http://x","headers":{"a":"b"}}`,                  // plain http upstream
		`{"type":"http","url":"https://${HOST}","headers":{"a":"b"}}`,           // URL needs host env
		`{"type":"http","url":"https://x","headers":{"a":"b"},"env":{"T":"s"}}`, // env stays on the host
		`{"command":"x","headers":{"a":"b"}}`,                                   // stdio
	} {
		if _, _, ok := mcpRoute("", "s", json.RawMessage(bad)); ok {
			t.Errorf("routed %s", bad)
		}
	}
}

func TestClaudeMCPHeaders(t *testing.T) {
	f := newClaudeConfigFixture(t)
	f.writeHost(`{"projects":{"/p":{"mcpServers":{"s":{"type":"http","url":"https://x",
		"headers":{"Authorization":"Bearer ${SBX_TEST_TOKEN}","X-Team":"${SBX_TEST_UNSET:-dev}"}}}}}}`)
	t.Setenv("SBX_TEST_TOKEN", "tok")
	h, err := ClaudeMCPHeaders(f.home, "/p", "s")
	if err != nil || h["Authorization"] != "Bearer tok" || h["X-Team"] != "dev" {
		t.Fatalf("headers %v, %v", h, err)
	}
	f.writeHost(`{"mcpServers":{"s":{"type":"http","url":"https://x","headers":{"Authorization":"Bearer ${SBX_TEST_UNSET}"}}}}`)
	if _, err := ClaudeMCPHeaders(f.home, "", "s"); err == nil {
		t.Fatal("unset variable without default must fail")
	}
	if _, err := ClaudeMCPHeaders(f.home, "/p", "s"); err == nil {
		t.Fatal("removed server must fail")
	}
}

// The host writes the agent's own config without following a symlink the
// agent planted next to it (~/.claude is writable inside).
func TestWriteClaudeConfigNoSymlinkFollow(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, ".claude.json")
	for _, planted := range []string{dst + ".sandboxai", dst} {
		_ = os.Remove(planted)
		if err := os.Symlink(victim, planted); err != nil {
			t.Fatal(err)
		}
		if !writeClaudeConfig(dst, []byte("{}")) {
			t.Fatal("write failed")
		}
		if b, _ := os.ReadFile(victim); string(b) != "keep" {
			t.Fatalf("wrote through planted %s: %q", planted, b)
		}
	}
}
