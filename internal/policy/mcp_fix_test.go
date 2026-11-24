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
	if s := got["|local"]; len(s.Fix) != 0 || len(s.Notes) != 0 {
		t.Fatalf("local: %+v, want no fix", s)
	}
	// A known safe option (--allow-http) is clean for doctor as for the sync.
	if s := got["|otherflag"]; len(s.Fix) != 3 {
		t.Fatalf("otherflag: %+v, want a fix", s)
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
	// Other mcp-remote options: fail closed, except known harmless ones.
	for raw, want := range map[string]bool{
		`{"command":"npx","args":["-y","mcp-remote","https://x/mcp","--static-oauth-client-info","{\"client_secret\":\"s\"}"]}`:                           true,
		`{"command":"mcp-remote","args":["https://x/mcp","--static-oauth-client-info","{}"]}`:                                                             true,
		`{"command":"/usr/local/bin/mcp-remote","args":["https://host/mcp-remote/sse?token=a1b2c3d4e5f6g7h8i9j0k1"]}`:                                     true,
		`{"command":"npx","args":["-p","mcp-remote@1","mcp-remote","https://x/mcp","--header","A: ${T}"]}`:                                                true, // npx -p: not a known launch
		`{"command":"node","args":["/usr/lib/node_modules/mcp-remote/dist/proxy.js","https://x/mcp","--header","X-Api-Key: abc123"]}`:                     true,
		`{"command":"npx","args":["mcp-remote","--header","X-Api-Key: abc","https://host/api/mcp-remote"]}`:                                               true,
		`{"command":"npx","args":["mcp-remote","https://x/sse#access_token=a1b2c3d4e5f6g7h8i9j0k1"]}`:                                                     true,
		`{"command":"npx","args":["mcp-remote","https://x/mcp","--static-oauth-client-info","{\"client_name\":\"mcp-remote\",\"client_secret\":\"s\"}"]}`: true,
		`{"command":"npx","args":["mcp-remote","https://x/sse?a1b2c3d4e5f6g7h8i9j0k1"]}`:                                                                  true,
		`{"command":"npx","args":["mcp-remote","https://x/mcp","--transport","bogus"]}`:                                                                   true,
		`{"command":"npx","args":["-y","mcp-remote","https://x/mcp","3334","--transport","sse-only","--debug","--allow-http"]}`:                           false,
	} {
		if mcpHasSecrets([]byte(raw)) != want {
			t.Fatalf("mcpHasSecrets(%s) = %v, want %v", raw, !want, want)
		}
	}
	// A harmless query: copied in; the note says to re-add it by hand.
	var q MCPHostOnly
	mcpRemoteFix(&q, []byte(`{"command":"npx","args":["mcp-remote","https://x.example.com/sse?client=myapp","--header","Authorization: Bearer ${T}"]}`))
	if q.Fix != nil || len(q.Notes) != 1 || !strings.Contains(q.Notes[0], "re-add the server by hand") {
		t.Fatalf("harmless query: %+v", q)
	}
	// ... with a literal header too: the note names the header.
	var qh MCPHostOnly
	mcpRemoteFix(&qh, []byte(`{"command":"npx","args":["mcp-remote","https://x.example.com/sse?client=myapp","--header","X-Api-Key: abc"],"env":{"N":"1"}}`))
	if len(qh.Notes) != 1 || !strings.Contains(qh.Notes[0], "header") {
		t.Fatalf("harmless query + literal header: %+v", qh)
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
	// Allow list: any query keeps a wrapper on the host, a harmless one too
	// (doctor's note says to re-add it by hand); a plain wrapper is copied in.
	if !mcpHasSecrets([]byte(`{"command":"npx","args":["mcp-remote","https://x/sse?client=myapp"]}`)) {
		t.Fatal("query copied in")
	}
	if mcpHasSecrets([]byte(`{"command":"npx","args":["mcp-remote","https://x/sse"]}`)) {
		t.Fatal("plain wrapper kept on the host")
	}
	for _, u := range []string{"https://x.example.com/mcp/AbC123dEf456GhI789+jKl==", "https://a1b2c3d4e5f6g7h8i9j0k1.mcp.example.com/sse", "https://x/a%2Fb"} {
		if !mcpHasSecrets([]byte(`{"command":"npx","args":["mcp-remote","` + u + `"]}`)) {
			t.Fatalf("token-like URL part copied in: %s", u)
		}
	}
	var why MCPHostOnly
	mcpRemoteFix(&why, []byte(`{"command":"npx","args":["mcp-remote","https://x.example.com/sse?client=myapp"]}`))
	if len(why.Notes) != 1 || !strings.Contains(why.Notes[0], "query") || !strings.Contains(why.Notes[0], "by hand") {
		t.Fatalf("host-only wrapper without headers: %+v", why)
	}
	if !mcpHasSecrets([]byte(`{"command":"npx","args":["mcp-remote","https://x/sse?key=a1b2c3d4e5f6g7h8i9j0k1"]}`)) {
		t.Fatal("token in the query copied in")
	}
}

// One rule (checkMCPRemote): every wrapper the sync keeps on the host gets a
// doctor note saying why, without the value; a clean one is copied in and
// gets a fix or nothing.
func TestMCPRemoteSyncDoctorAgree(t *testing.T) {
	t.Setenv("T", "x")
	for _, raw := range []string{
		`{"command":"npx","args":["mcp-remote","https://x.example.com/sse?client=myapp","--header","A: ${T}"]}`,
		`{"command":"npx","args":["mcp-remote","https://x.example.com/mcp","--static-oauth-client-info","sk-opt"]}`,
		`{"command":"node","args":["/x/mcp-remote/proxy.js","https://x.example.com/mcp"]}`,
		`{"command":"npx","args":["mcp-remote","https://x.example.com/mcp?","--header","A: ${T}"]}`,
		`{"command":"npx","args":["mcp-remote","https://x.example.com/${T}/mcp"]}`,
		`{"command":"npx","args":["mcp-remote","https://x.example.com/mcp","--header","X-Key: sk-hdr"],"env":{"N":"1"}}`,
		`{"command":"npx","args":["mcp-remote","https://x.example.com/mcp","--header"]}`,
	} {
		if !mcpHasSecrets([]byte(raw)) {
			t.Fatalf("copied in: %s", raw)
		}
		var h MCPHostOnly
		mcpRemoteFix(&h, []byte(raw))
		if len(h.Fix) != 0 || len(h.Notes) != 1 || strings.Contains(h.Notes[0], "sk-") || strings.Contains(h.Notes[0], "myapp") {
			t.Fatalf("%s: doctor %+v, want one note without the value", raw, h)
		}
	}
	// Clean, with options: the --transport given decides the fix's transport.
	for raw, want := range map[string]string{
		`{"command":"npx","args":["mcp-remote","https://x.example.com/sse","3334","--transport","http-only","--debug","--header","A: Bearer ${T}"]}`: "--transport http ",
		`{"command":"npx","args":["mcp-remote","https://x.example.com/mcp","--silent","--transport","sse-only","--header","A: Bearer ${T}"]}`:        "--transport sse ",
		`{"command":"npx","args":["mcp-remote","https://x.example.com/mcp","--transport","sse-first","--header","A: Bearer ${T}"]}`:                  "--transport sse ",
	} {
		if mcpHasSecrets([]byte(raw)) {
			t.Fatalf("clean wrapper kept on the host: %s", raw)
		}
		var h MCPHostOnly
		mcpRemoteFix(&h, []byte(raw))
		if len(h.Fix) != 3 || !strings.Contains(h.Fix[2], want) {
			t.Fatalf("%s: fix %q, want %q", raw, h.Fix, want)
		}
	}
	// Review findings: a token as the scheme word or in the header name, a
	// short key in the path, a server that is not a wrapper.
	wrap := func(url string, args ...string) string {
		b, _ := json.Marshal(map[string]any{"command": "npx", "args": append([]string{"mcp-remote", url}, args...)})
		return string(b)
	}
	for raw, want := range map[string]bool{
		wrap("https://x.example.com/mcp", "--header", "X-Auth: ghp1234567890abcdefXYZ ${T}"):                          true,
		wrap("https://x.example.com/mcp", "--header", "Authorization: ApiKey ${T}"):                                   true, // only Bearer, Basic, Token
		wrap("https://x.example.com/mcp", "--header", "X-Key-a1b2c3d4e5f6g7h8i9j0k1: ${T}"):                           true,
		wrap("https://x.example.com/mcp", "--header", "X-sk_live_a1b2c3d4e5f6g7h8i9: ${T}"):                           true,
		wrap("https://x.example.com/mcp", "--header", "X Key: ${T}"):                                                  true,
		wrap("https://api.example.com/mcp/AbCdEfGhIjKlMnOpQr"):                                                        true,
		wrap("https://api.example.com/mcp/1234567890123456"):                                                          true,
		wrap("https://api.example.com/s/123e4567-e89b-12d3-a456-426614174000/mcp"):                                    true,
		`{"command":"node","args":["C:\\npm\\node_modules\\mcp-remote\\dist\\proxy.js","https://x.example.com/mcp"]}`: true,
		`{"command":"C:\\npm\\mcp-remote.cmd","args":["https://x.example.com/mcp","--foo"]}`:                          true,
		// Still clean: usual names, versions, host names, scheme words in any case.
		wrap("https://mcp.example.com/v1/sse", "--header", "Authorization: bearer ${T}"):                false,
		wrap("https://mcp.example.com/mcp", "--header", "X-GitHub-Api-Version: ${T}"):                   false,
		wrap("https://mcp.example.com/mcp", "--header", "Ocp-Apim-Subscription-Key: ${T}"):              false,
		wrap("https://mcp.example.com/mcp", "--header", "MCP-Protocol-Version: 2025-06-18"):             false,
		wrap("https://ec2-54-123-45-67.eu-central-1.compute.example.com/2025-06-18/github-copilot/mcp"): false,
		wrap("https://mcp.example.com/modelcontextprotocol/mcp-remote"):                                 false,
		// Not a wrapper: the general rule applies (no env, no headers: copied in).
		`{"command":"node","args":["/home/u/src/my-mcp-remote-tools/index.js"]}`:      false,
		`{"command":"my-server","args":["--url","https://x.example.com/mcp-remote"]}`: false,
	} {
		if mcpHasSecrets([]byte(raw)) != want {
			t.Fatalf("mcpHasSecrets(%s) = %v, want %v", raw, !want, want)
		}
		var h MCPHostOnly
		mcpRemoteFix(&h, []byte(raw))
		if want && (len(h.Notes) != 1 || len(h.Fix) != 0) || !want && len(h.Notes) != 0 && len(h.Fix) == 0 {
			t.Fatalf("%s: doctor %+v disagrees with the sync (%v)", raw, h, want)
		}
	}
	// Clean but http: copied in, no route; doctor says so instead of nothing.
	var h MCPHostOnly
	mcpRemoteFix(&h, []byte(`{"command":"npx","args":["mcp-remote","http://x.example.com/mcp","--allow-http","--header","A: ${T}"]}`))
	if len(h.Fix) != 0 || len(h.Notes) != 1 || !strings.Contains(h.Notes[0], "https") {
		t.Fatalf("http wrapper: %+v", h)
	}
}
