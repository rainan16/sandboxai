package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// G16: doctor names host-only MCP servers and, for an mcp-remote wrapper
// with ${VAR} headers, the commands that make it routable; never a fix that
// would print a literal token or lose a variable from the server's env.
func TestClaudeMCPHostOnly(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MCP_FIX_TOKEN", "x")
	cfg := `{
	  "mcpServers": {
	    "hub": {"type": "stdio", "command": "npx", "args": ["-y", "mcp-remote", "https://hub.example.com/mcp", "--header", "Authorization: Bearer ${MCP_FIX_TOKEN}"], "env": {"NODE_OPTIONS": "--use-system-ca"}},
	    "literal": {"command": "npx", "args": ["mcp-remote@0.1", "https://l.example.com/mcp", "--header=Authorization: Bearer sk-123"], "env": {"N": "1"}},
	    "serverenv": {"command": "npx", "args": ["mcp-remote", "https://s.example.com/mcp", "--header", "X-Key:${KEY}"], "env": {"KEY": "sk-456"}},
	    "unset": {"command": "mcp-remote", "args": ["https://u.example.com/mcp", "--header", "X-Key: ${MCP_FIX_UNSET}"], "env": {"N": "1"}},
	    "otherflag": {"command": "npx", "args": ["mcp-remote", "https://o.example.com/mcp", "--allow-http", "--header", "X: ${MCP_FIX_TOKEN}"], "env": {"N": "1"}},
	    "local": {"command": "my-server", "env": {"TOKEN": "sk-789"}},
	    "routed": {"type": "http", "url": "https://r.example.com/mcp", "headers": {"Authorization": "Bearer ${MCP_FIX_TOKEN}"}},
	    "plain": {"command": "my-server"},
	    "query": {"command": "npx", "args": ["mcp-remote", "https://q.example.com/mcp?token=sk-q", "--header", "A: ${MCP_FIX_TOKEN}"], "env": {"N": "1"}},
	    "mixed": {"command": "npx", "args": ["mcp-remote", "https://m.example.com/mcp", "--header", "X-Key: sk-m${MCP_FIX_TOKEN}"], "env": {"N": "1"}},
	    "default": {"command": "npx", "args": ["mcp-remote", "https://d.example.com/mcp", "--header", "X-Key: ${MCP_FIX_UNSET:-sk-d}"], "env": {"N": "1"}},
	    "noenv": {"command": "npx", "args": ["-y", "mcp-remote", "https://n.example.com/mcp", "--header", "Authorization: Bearer ${MCP_FIX_TOKEN}"]},
	    "noenvliteral": {"command": "npx", "args": ["mcp-remote", "https://nl.example.com/mcp", "--header", "Authorization: Bearer sk-nl"]},
	    "pathtoken": {"command": "npx", "args": ["mcp-remote", "https://p.example.com/s/a1b2c3d4e5f6g7h8i9j0k1/mcp", "--header", "A: ${MCP_FIX_TOKEN}"], "env": {"N": "1"}},
	    "win": {"command": "cmd", "args": ["/c", "npx", "-y", "mcp-remote", "https://w.example.com/mcp", "--header", "A: ${MCP_FIX_TOKEN}"], "env": {"N": "1"}},
	    "dup": {"command": "npx", "args": ["mcp-remote", "https://dup.example.com/mcp", "--header", "X: ${MCP_FIX_TOKEN}", "--header", "X: ${MCP_FIX_TOKEN}"], "env": {"N": "1"}},
	    "sse": {"command": "npx", "args": ["mcp-remote", "https://s.example.com/v1/sse", "--header", "Authorization: Bearer ${MCP_FIX_TOKEN}"], "env": {"N": "1"}}
	  },
	  "projects": {"/work/p'1": {"mcpServers": {"hub": {"command": "npx", "args": ["-y", "mcp-remote", "https://hub.example.com/mcp", "--header", "A: ${MCP_FIX_TOKEN}"], "env": {"X": "1"}}}}}
	}`
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	got := map[string]MCPHostOnly{}
	var order []string
	for _, s := range ClaudeMCPHostOnly(home) {
		got[s.Scope+"|"+s.Name] = s
		order = append(order, s.Scope+"|"+s.Name)
	}
	want := []string{"|default", "|dup", "|hub", "|literal", "|local", "|mixed", "|noenv", "|noenvliteral", "|otherflag", "|pathtoken", "|query", "|serverenv", "|sse", "|unset", "|win", "/work/p'1|hub"}
	if !slices.Equal(order, want) {
		t.Fatalf("host-only %q, want %q (routed and plain servers are not host-only)", order, want)
	}
	if f := got["|hub"].Fix; !slices.Equal(f, []string{
		`b=$(mktemp ~/.claude.json.sandboxai-bak-XXXXXX) && cp ~/.claude.json "$b" && echo "undo: cp '$b' ~/.claude.json"`,
		"claude mcp remove --scope user 'hub'",
		"claude mcp add --transport http --scope user 'hub' 'https://hub.example.com/mcp' --header 'Authorization: Bearer ${MCP_FIX_TOKEN}'",
	}) {
		t.Fatalf("hub fix %q", f)
	}
	// --fix-mcp writes New: it must be the routable entry; Old is the
	// current one, for rollback.
	if h := got["|hub"]; h.ClaudeScope != "user" || h.Dir != "" || !strings.Contains(string(h.Old), "mcp-remote") {
		t.Fatalf("hub plan %+v", h)
	} else if _, _, ok := mcpRoute("", "hub", h.New); !ok {
		t.Fatalf("hub new entry %s is not routable", h.New)
	}
	if h := got["/work/p'1|hub"]; h.ClaudeScope != "local" || h.Dir != "/work/p'1" {
		t.Fatalf("project plan %+v", h)
	}
	if n := got["|hub"].Notes; len(n) != 3 || !strings.Contains(n[1], "NODE_OPTIONS") || !strings.Contains(n[2], "undo") {
		t.Fatalf("hub notes %q", n)
	}
	// No fix wherever printing it could show a secret.
	for _, k := range []string{"|literal", "|serverenv", "|query", "|mixed", "|default", "|pathtoken", "|noenvliteral", "|dup"} {
		s := got[k]
		if len(s.Fix) != 0 || len(s.Notes) != 1 {
			t.Fatalf("%s: %+v, want no fix and one note", k, s)
		}
		if strings.Contains(s.Notes[0], "sk-") {
			t.Fatalf("%s: note shows a secret: %q", k, s.Notes[0])
		}
	}
	if s := got["|unset"]; len(s.Fix) != 3 || len(s.Notes) != 4 || !strings.Contains(s.Notes[0], "MCP_FIX_UNSET") {
		t.Fatalf("unset: %+v, want the fix and a note on the unset variable", s)
	}
	for _, k := range []string{"|local", "|otherflag"} {
		if s := got[k]; len(s.Fix) != 0 || len(s.Notes) != 0 {
			t.Fatalf("%s: %+v, want no fix", k, s)
		}
	}
	// Copied in (no env) but its ${VAR} header is unset inside: the fix too.
	if s := got["|noenv"]; !s.Inside || len(s.Fix) != 3 {
		t.Fatalf("noenv: %+v, want copied in with a fix", s)
	}
	// A literal token in args keeps the server on the host (never copied in).
	for _, raw := range []string{
		`{"command":"npx","args":["-y","mcp-remote","https://x/mcp","--transport","http-only","--header","Authorization: Bearer sk-live"]}`,
		`{"command":"pnpm","args":["dlx","mcp-remote@1","https://x/mcp?key=sk-q","--debug"]}`,
	} {
		if !mcpHasSecrets([]byte(raw)) {
			t.Fatalf("literal secret with other options copied in: %s", raw)
		}
	}
	if mcpHasSecrets([]byte(`{"command":"npx","args":["mcp-remote","https://x/mcp","--transport","http-only","--header","A: Bearer ${T}"]}`)) {
		t.Fatal("${VAR} header counted as a literal secret")
	}
	// Fail closed: only known plain headers with no token-like value pass.
	for raw, want := range map[string]bool{
		`{"command":"npx","args":["mcp-remote","https://x/mcp","--header","Accept: application/json"]}`:                              false,
		`{"command":"npx","args":["mcp-remote","https://x/mcp","--header","mcp-protocol-version: 2025-06-18"]}`:                      false,
		`{"command":"npx","args":["mcp-remote","https://x/mcp","--header","X-Tenant: abc123"]}`:                                      true,
		`{"command":"npx","args":["mcp-remote","https://x/mcp","--header","X-Api-Key: abc"]}`:                                        true,
		`{"command":"npx","args":["mcp-remote","https://x/mcp","--header","User-Agent: a1b2c3d4e5f6g7h8i9j0k1"]}`:                    true,
		`{"command":"npx","args":["mcp-remote","https://x/mcp","--header","no colon"]}`:                                              true,
		`{"command":"npx","args":["mcp-remote","https://x/mcp","--header","Cache-Control: dGhpc2lzYXZlcnlzZWNyZXRrZXk9PQ=="]}`:       true,
		`{"command":"npx","args":["mcp-remote","https://x/mcp","--header","User-Agent: ${UA:-sk-live}"]}`:                            true,
		`{"command":"npx","args":["mcp-remote","https://x/mcp","--header","Accept-Token: abc"]}`:                                     true,
		`{"command":"npx","args":["mcp-remote","https://x/mcp","--header","User-Agent: 48213977561203984471"]}`:                      true,
		`{"command":"npx","args":["mcp-remote","https://x/mcp","--header","Cache-Control: ab12cd34ef56"]}`:                           true,
		`{"command":"npx","args":["mcp-remote","https://x/mcp","--header","User-Agent: Zx8kQ2pL9vR4tY7wB1n+Hc5Jm3Df6Gs0Ka2/Pq8Wr"]}`: true,
		`{"command":"npx","args":["mcp-remote","https://x/mcp","--header","Accept: zx8kq2pl9vr4ty7w"]}`:                              true,
		`{"command":"npx","args":["mcp-remote","https://x/mcp","--header","User-Agent: Mozilla/5.0"]}`:                               true,
		`{"command":"npx","args":["mcp-remote","https://x/mcp","--header","Accept: application/vnd.api+json"]}`:                      false,
		`{"command":"npx","args":["mcp-remote","https://x/mcp","--header","Cache-Control: no-cache, max-age=0"]}`:                    false,
	} {
		if mcpHasSecrets([]byte(raw)) != want {
			t.Fatalf("mcpHasSecrets(%s) = %v, want %v", raw, !want, want)
		}
	}
	// A plain header comes along in the printed command; the ${VAR} checks
	// apply to the others.
	var plain MCPHostOnly
	mcpRemoteFix(&plain, []byte(`{"command":"npx","args":["mcp-remote","https://a.example.com/mcp","--header","Accept: application/json","--header","Authorization: Bearer ${MCP_FIX_TOKEN}"],"env":{"N":"1"}}`))
	var works MCPHostOnly
	mcpRemoteFix(&works, []byte(`{"command":"npx","args":["mcp-remote","https://a.example.com/mcp","--header","Accept: application/json"]}`))
	if works.Fix != nil {
		t.Fatalf("plain headers, no env (works inside) but a fix: %+v", works)
	}
	if len(plain.Fix) != 3 || !strings.Contains(plain.Fix[2], "--header 'Accept: application/json' --header 'Authorization: Bearer ${MCP_FIX_TOKEN}'") {
		t.Fatalf("plain header fix %q, notes %q", plain.Fix, plain.Notes)
	}
	if s := got["|noenvliteral"]; s.Inside {
		t.Fatalf("noenvliteral: %+v, want kept on the host", s)
	}
	if f := got["|win"].Fix; len(f) != 3 || !strings.Contains(f[2], "'https://w.example.com/mcp'") {
		t.Fatalf("cmd /c fix %q", f)
	}
	if f := got["|sse"].Fix; len(f) != 3 || !strings.Contains(f[2], "--transport sse ") {
		t.Fatalf("sse fix %q", f)
	}
	if f := got["/work/p'1|hub"].Fix; len(f) != 3 || !strings.HasPrefix(f[2], `cd '/work/p'\''1' && claude mcp add --transport http --scope local 'hub' `) {
		t.Fatalf("project fix %q", f)
	}
}

// --fix-mcp's write: only when the entry is still what doctor read, in the
// right scope, the rest of the file kept.
func TestSetClaudeMCPEntry(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".claude.json")
	cfg := `{"keep":1,"mcpServers":{"a":{"command":"x"}},"projects":{"/p":{"mcpServers":{"a":{"command":"y"}},"trust":true},"/odd":"not an object"}}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SetClaudeMCPEntry(home, "/p", "a", []byte(`{"command":"x"}`), []byte(`{"type":"http"}`)); err == nil {
		t.Fatal("wrote although the project entry differs from the one given")
	}
	if err := SetClaudeMCPEntry(home, "/p", "a", []byte(`{"command": "y"}`), []byte(`{"type":"http"}`)); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	proj := got["projects"].(map[string]any)["/p"].(map[string]any)
	if got["keep"] != 1.0 || got["mcpServers"].(map[string]any)["a"].(map[string]any)["command"] != "x" ||
		proj["trust"] != true || proj["mcpServers"].(map[string]any)["a"].(map[string]any)["type"] != "http" {
		t.Fatalf("after the write: %s", b)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", fi.Mode())
	}
	if got["trust"] != nil || got["projects"].(map[string]any)["/odd"] != "not an object" {
		t.Fatalf("project keys leaked to the top or another project changed: %s", b)
	}
	// Harmless query, no headers: copied in as before; a token-like query
	// value keeps it on the host.
	if mcpHasSecrets([]byte(`{"command":"npx","args":["mcp-remote","https://x/sse?client=myapp"]}`)) {
		t.Fatal("harmless query kept on the host")
	}
	if !mcpHasSecrets([]byte(`{"command":"npx","args":["mcp-remote","https://x/sse?key=a1b2c3d4e5f6g7h8i9j0k1"]}`)) {
		t.Fatal("token in the query copied in")
	}
}
