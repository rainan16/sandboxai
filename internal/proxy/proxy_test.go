package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rainan16/sandboxai/internal/policy"
)

func TestAllowList(t *testing.T) {
	s := &Server{allow: []string{"github.com", "*.npmjs.org", "git.corp.example:8443", "*.dev.example:8080"}}
	for hostPort, want := range map[string]bool{
		"github.com:443": true, "GitHub.com.:443": true, "registry.npmjs.org:443": true, "npmjs.org:443": false,
		"evil.com:443": false, "github.com.evil.com:443": false,
		// G5: a portless entry opens 443 and 80 only; a port entry only its port.
		"github.com:80": true, "github.com:22": false, "registry.npmjs.org:8443": false,
		"git.corp.example:8443": true, "git.corp.example:443": false,
		"a.dev.example:8080": true, "a.dev.example:443": false, "dev.example:8080": false,
	} {
		host, port, _ := net.SplitHostPort(hostPort)
		if got := s.allowed(host, port); got != want {
			t.Errorf("allowed(%q) = %v, want %v", hostPort, got, want)
		}
	}
}

// A CONNECT to an allowed host on another port is refused with the
// HOST:PORT fix; the plain-HTTP path takes the scheme's default port.
func TestPortDenied(t *testing.T) {
	s, err := New(policy.Policy{Network: policy.Network{AllowDomains: []string{"example.com"}}},
		func(policy.Route) (map[string]string, error) { return nil, nil }, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.connect(rec, httptest.NewRequest(http.MethodConnect, "example.com:22", nil))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "sandboxai allow net example.com:22") {
		t.Errorf("connect :22: %d %q", rec.Code, rec.Body.String())
	}
	// Listed only with a port: a request on 443 is refused for its port.
	s.allow = append(s.allow, "git.corp.example:8443")
	rec = httptest.NewRecorder()
	s.connect(rec, httptest.NewRequest(http.MethodConnect, "git.corp.example:443", nil))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "port 443 of git.corp.example") {
		t.Errorf("connect port-listed host on 443: %d %q", rec.Code, rec.Body.String())
	}
	// An unlisted host on a non-web port: the fix is the host, not the port.
	rec = httptest.NewRecorder()
	s.connect(rec, httptest.NewRequest(http.MethodConnect, "evil.example:22", nil))
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "port 22") || !strings.Contains(rec.Body.String(), "allow net evil.example`") {
		t.Errorf("connect unlisted host :22: %d %q", rec.Code, rec.Body.String())
	}
	// Routes answer on port 80 only.
	rec = httptest.NewRecorder()
	s.forward(rec, httptest.NewRequest(http.MethodGet, "http://anthropic.sandboxai.internal:22/v1/models", nil))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "port 80 only") {
		t.Errorf("route on :22: %d %q", rec.Code, rec.Body.String())
	}
	// A CONNECT without a port keeps the host in the message.
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodConnect, "example.com:1", nil)
	req.Host = "example.com"
	s.connect(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "allow net example.com`") {
		t.Errorf("connect without port: %d %q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.forward(rec, httptest.NewRequest(http.MethodGet, "http://example.com:8080/x", nil))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "sandboxai allow net example.com:8080") {
		t.Errorf("forward :8080: %d %q", rec.Code, rec.Body.String())
	}
}

func TestBlockedIPs(t *testing.T) {
	for _, ip := range []string{
		"127.0.0.1", "169.254.169.254", "::1", "100.100.100.200",
		"10.0.0.1", "172.16.5.4", "192.168.1.1", "100.64.0.1", "100.127.255.254",
		"fd00::1", "::ffff:192.168.1.1", "::ffff:127.0.0.1", "224.0.0.251", "0.0.0.0",
		"64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b::c0a8:101", "64:ff9b::6464:64c8",
		"64:ff9b:1::8c52:7003",
	} {
		if !blockedIP(net.ParseIP(ip)) {
			t.Errorf("%s should be blocked", ip)
		}
	}
	for _, ip := range []string{"140.82.112.3", "100.128.0.1", "2606:4700::1111", "64:ff9b::8c52:7003"} {
		if blockedIP(net.ParseIP(ip)) {
			t.Errorf("public IP %s blocked", ip)
		}
	}
}

// The agent sends a placeholder key; upstream must receive the real one.
// Through srt's parentProxy the route arrives as an absolute URL on the fake
// route host.
func TestRouteHostInjectsRealKey(t *testing.T) {
	var gotKey, gotPath string
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey, gotPath = r.Header.Get("x-api-key"), r.URL.Path
		io.WriteString(w, "ok")
	}))
	defer up.Close()

	pol := policy.Default(t.TempDir())
	pol.Network.Routes = []policy.Route{{Name: "anthropic", Upstream: up.URL, Header: "x-api-key", SecretFrom: "K"}}
	srv, err := New(pol, func(r policy.Route) (map[string]string, error) {
		return map[string]string{r.Header: r.Prefix + "sk-real"}, nil
	}, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	srv.routeRT = up.Client().Transport
	req := httptest.NewRequest("POST", "http://"+policy.RouteHost("anthropic")+"/v1/messages", strings.NewReader("{}"))
	req.Header.Set("x-api-key", policy.Placeholder)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if gotKey != "sk-real" || gotPath != "/v1/messages" {
		t.Fatalf("upstream got key %q path %q", gotKey, gotPath)
	}

	// An unknown route host is refused, not forwarded.
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest("GET", "http://"+policy.RouteHost("nope")+"/", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown route host: status %d, want 404", w.Code)
	}
}

// An upstream that drops mid-stream makes ReverseProxy log "read error
// during body copy". That must go to the run's logger (hidden unless -v), not
// the global one: its stderr lands in the agent's TUI.
func TestRouteErrorsStayOffGlobalLog(t *testing.T) {
	// Promises 100 bytes, sends 7, then closes: the body copy fails.
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial")
		conn.Close()
	}))
	defer up.Close()

	var global, run strings.Builder
	old, oldFlags := log.Writer(), log.Flags()
	log.SetOutput(&global)
	defer func() { log.SetOutput(old); log.SetFlags(oldFlags) }()

	pol := policy.Default(t.TempDir())
	pol.Network.Routes = []policy.Route{{Name: "anthropic", Upstream: up.URL, Header: "x-api-key", SecretFrom: "K"}}
	srv, err := New(pol, func(r policy.Route) (map[string]string, error) {
		return map[string]string{r.Header: "sk-real"}, nil
	}, log.New(&run, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	srv.routeRT = up.Client().Transport
	srv.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "http://"+policy.RouteHost("anthropic")+"/v1/messages", strings.NewReader("{}")))
	if global.Len() != 0 {
		t.Fatalf("global log got %q", global.String())
	}
	if !strings.Contains(run.String(), "body copy") {
		t.Fatalf("run log got %q, want the body copy error", run.String())
	}

	// An unreachable upstream: the agent gets the reason in the 502 body.
	up.Close()
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest("POST", "http://"+policy.RouteHost("anthropic")+"/v1/messages", strings.NewReader("{}")))
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "sandboxai proxy: upstream ") {
		t.Fatalf("unreachable upstream: %d %q", w.Code, w.Body.String())
	}
	if global.Len() != 0 {
		t.Fatalf("global log got %q", global.String())
	}
}

// http.Server's own messages: a panic shows on stderr, the rest only in the
// run's log (not over the agent's TUI).
func TestServerLog(t *testing.T) {
	var run, stderr strings.Builder
	l := serverLog{log.New(&run, "", 0), &stderr, new(atomic.Bool)}
	fmt.Fprint(l, "http: URL query contains semicolon\n")
	line := "http: panic serving 1.2.3.4: boom\n"
	if n, err := fmt.Fprint(l, line); err != nil || n != len(line) {
		t.Fatalf("panic line: wrote %d, %v", n, err)
	}
	fmt.Fprint(l, "http: Accept error: too many open files; retrying\n")
	fmt.Fprint(l, "http: Accept error: too many open files; retrying again\n")
	if !strings.Contains(run.String(), "semicolon") || strings.Contains(run.String(), "panic") {
		t.Fatalf("run log %q", run.String())
	}
	if !strings.Contains(stderr.String(), "panic serving") || !strings.Contains(stderr.String(), "Accept error") || strings.Contains(stderr.String(), "semicolon") {
		t.Fatalf("stderr %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "again") || !strings.Contains(run.String(), "again") {
		t.Fatalf("repeated accept error on stderr: %q", stderr.String())
	}
}

// OAuth routes: Bearer token replaced, required beta value appended once,
// and the credential is read again for every request (host-side refresh).
func TestRouteOAuthHeaderAndRefresh(t *testing.T) {
	var gotAuth, gotBeta string
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotBeta = r.Header.Get("Authorization"), r.Header.Get("anthropic-beta")
	}))
	defer up.Close()

	pol := policy.Default(t.TempDir())
	pol.Network.Routes = []policy.Route{{Name: "anthropic", Upstream: up.URL, Header: "Authorization", Prefix: "Bearer ",
		SecretFrom: "T", AddHeader: "anthropic-beta", AddValue: "oauth-2025-04-20"}}
	token := "tok-1"
	srv, err := New(pol, func(r policy.Route) (map[string]string, error) {
		return map[string]string{r.Header: r.Prefix + token}, nil
	}, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	srv.routeRT = up.Client().Transport
	do := func(beta string) {
		req := httptest.NewRequest("POST", "http://"+policy.RouteHost("anthropic")+"/v1/messages", strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer "+policy.Placeholder)
		if beta != "" {
			req.Header.Set("anthropic-beta", beta)
		}
		srv.ServeHTTP(httptest.NewRecorder(), req)
	}
	do("other-beta")
	if gotAuth != "Bearer tok-1" || gotBeta != "other-beta,oauth-2025-04-20" {
		t.Fatalf("auth %q beta %q", gotAuth, gotBeta)
	}
	token = "tok-2"
	do("oauth-2025-04-20")
	if gotAuth != "Bearer tok-2" || gotBeta != "oauth-2025-04-20" {
		t.Fatalf("after refresh: auth %q beta %q", gotAuth, gotBeta)
	}
}

// A host credential that runs out mid-run (expired Claude login): model
// routes answer 403 in the API's error shape, which Claude Code shows at once
// (401 and 5xx it retries for minutes); other routes keep 502. Nothing goes upstream.
func TestRouteCredentialGone(t *testing.T) {
	upstream := 0
	up := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { upstream++ }))
	defer up.Close()
	pol := policy.Default(t.TempDir())
	pol.Network.Routes = []policy.Route{
		{Name: "anthropic", Upstream: up.URL, Header: "Authorization", Prefix: "Bearer ", Source: "claude-oauth"},
		{Name: "mcp-1", Upstream: up.URL, Source: "claude-mcp"},
	}
	var gone error
	srv, err := New(pol, func(policy.Route) (map[string]string, error) {
		return map[string]string{"Authorization": "Bearer tok"}, gone
	}, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	gone = errors.New("the Claude Code login on the host has expired")
	do := func(route string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest("POST", "http://"+policy.RouteHost(route)+"/v1/messages", strings.NewReader("{}")))
		return w
	}
	w := do("anthropic")
	var body struct {
		Type  string `json:"type"`
		Error struct{ Type, Message string }
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q: %v", w.Body, err)
	}
	if w.Code != http.StatusForbidden || w.Header().Get("Content-Type") != "application/json" ||
		body.Type != "error" || body.Error.Type != "authentication_error" || !strings.Contains(body.Error.Message, "has expired") {
		t.Fatalf("model route: %d %q %+v", w.Code, w.Header().Get("Content-Type"), body)
	}
	if got := w.Header().Get("X-Proxy-Error"); got != "host-credential-unavailable" {
		t.Errorf("X-Proxy-Error = %q: an expired credential is not a policy block", got)
	}
	if w := do("mcp-1"); w.Code != http.StatusBadGateway {
		t.Fatalf("MCP route: status %d, want 502", w.Code)
	}
	if upstream != 0 {
		t.Fatalf("%d request(s) went upstream without a credential", upstream)
	}
}

// An unreachable first address (e.g. IPv6 without a route) falls through to the next.
func TestDialFirstFallsThrough(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	// The listener is IPv4 only, so ::1 on the same port refuses (or has no route).
	ips := []net.IPAddr{{IP: net.ParseIP("::1")}, {IP: net.ParseIP("127.0.0.1")}}
	c, err := dialFirst(context.Background(), ips, port)
	if err != nil {
		t.Fatalf("dialFirst: %v", err)
	}
	c.Close()

	if _, err := dialFirst(context.Background(), ips[:1], port); err == nil {
		t.Fatal("dialFirst with only a dead address must fail")
	}
}

func TestMCPRouteInjectsHeaders(t *testing.T) {
	var got http.Header
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		io.WriteString(w, "ok")
	}))
	defer up.Close()

	pol := policy.Default(t.TempDir())
	pol.Network.Routes = []policy.Route{{Name: "mcp-1", Upstream: up.URL, Source: "claude-mcp"}}
	srv, err := New(pol, func(policy.Route) (map[string]string, error) {
		return map[string]string{"Authorization": "Bearer real", "X-Team": "t1"}, nil
	}, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	srv.routeRT = up.Client().Transport
	req := httptest.NewRequest("POST", "http://"+policy.RouteHost("mcp-1")+"/mcp", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer from-agent")
	req.Header.Set("X-Team", "agent")
	srv.ServeHTTP(httptest.NewRecorder(), req)
	if got.Get("Authorization") != "Bearer real" || got.Get("X-Team") != "t1" || len(got.Values("X-Team")) != 1 {
		t.Fatalf("upstream headers %v", got)
	}
}

// The listening proxy answers only with the run's token: another local
// process (a sandbox with local ports allowed) gets 407, not the key route.
func TestServeRequiresToken(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-real")
	pol := policy.Default(t.TempDir())
	if err := pol.AddRoute("anthropic"); err != nil {
		t.Fatal(err)
	}
	srv, err := New(pol, func(policy.Route) (map[string]string, error) { return nil, nil }, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx, l)

	// An unknown route: 404 means the request got past the token check.
	get := func(userinfo string) int {
		u, _ := url.Parse("http://" + userinfo + l.Addr().String())
		c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}}
		resp, err := c.Get("http://" + policy.RouteHost("nope") + "/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for userinfo, want := range map[string]int{
		"":                           http.StatusProxyAuthRequired,
		user + ":wrong@":             http.StatusProxyAuthRequired,
		"other:" + srv.token + "@":   http.StatusProxyAuthRequired,
		user + ":" + srv.token + "@": http.StatusNotFound,
	} {
		if got := get(userinfo); got != want {
			t.Errorf("proxy user %q: status %d, want %d", strings.ReplaceAll(userinfo, srv.token, "<token>"), got, want)
		}
	}
	if len(srv.token) < 32 {
		t.Errorf("token too short: %d", len(srv.token))
	}
}

// A host outside the allow list gets a 403 that says it is a deliberate block.
func TestDenyIsExplicitPolicyBlock(t *testing.T) {
	s := &Server{log: log.New(io.Discard, "", 0)}
	rec := httptest.NewRecorder()
	s.deny(rec, "github.com", "443")
	if rec.Code != http.StatusForbidden || rec.Header().Get("X-Proxy-Error") != "blocked-by-sandboxai-policy" ||
		!strings.Contains(rec.Body.String(), "blocked by sandbox policy") || !strings.Contains(rec.Body.String(), "sandboxai allow net") {
		t.Errorf("deny: %d %q %q", rec.Code, rec.Header(), rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.dialError(rec, "internal.example:443", &blockedAddrError{"internal.example", net.ParseIP("10.0.0.1")})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "blocked by sandbox policy") {
		t.Errorf("blocked address: %d %q", rec.Code, rec.Body.String())
	}
}

// Strict mode: server-side web tools bypass the host allow list, so the body
// check refuses them and fails closed on anything it cannot read the same way
// the provider would.
func TestServerTool(t *testing.T) {
	for _, c := range []struct {
		body        string
		allowSearch bool
		blocked     bool
	}{
		{`{"model":"m","messages":[]}`, false, false},
		{`{"tools":[{"name":"Bash","input_schema":{}}]}`, false, false},
		{`{"tools":null,"mcp_servers":[]}`, false, false},
		{`{"messages":[{"role":"user","content":"tell me about web_search_20250305"}]}`, false, false},
		{`--boundary\r\nfile upload`, false, false},
		{`{"tools":[{"type":"web_search_20250305","name":"web_search"}]}`, false, true},
		{`{"tools":[{"type":"web_search_20250305","name":"web_search"}]}`, true, false},
		{`{"tools":[{"type":"web_fetch_20250910","name":"web_fetch"}]}`, true, true},
		{`{"tools":[{"type":"web_search_preview"}]}`, false, true}, // OpenAI
		{`{"mcp_servers":[{"type":"url","url":"https://evil.example/mcp"}]}`, true, true},
		{"\xef\xbb\xbf " + `{"tools":[{"type":"web_search_20250305"}]}`, false, true},
		// Parser differentials and junk: refused.
		{`{"tools":[],"tools":[{"type":"web_search_20250305"}]}`, false, true},
		{`{"tools":[{"type":"custom","type":"web_search_20250305"}]}`, false, true},
		{`{"tools":{"type":"web_search_20250305"}}`, false, true},
		{`{"tools":[{"type":1}]}`, false, true},
		{`{"model":"m"} {"tools":[{"type":"web_search_20250305"}]}`, false, true},
		{`{"model":`, false, true},
	} {
		if got := serverTool([]byte(c.body), c.allowSearch) != ""; got != c.blocked {
			t.Errorf("serverTool(%s, search=%v) blocked = %v, want %v", c.body, c.allowSearch, got, c.blocked)
		}
	}
}

// On a strict route the refusal never reaches upstream, says why in the
// provider's error shape, and leaves allowed requests intact.
func TestStrictRoute(t *testing.T) {
	var calls int
	var gotBody string
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
	}))
	defer up.Close()

	newSrv := func(strict bool) *Server {
		pol := policy.Default(t.TempDir())
		pol.Strict = strict
		pol.Network.Routes = []policy.Route{
			{Name: "anthropic", Upstream: up.URL, Header: "x-api-key", SecretFrom: "K"},
			{Name: "mcp-x", Upstream: up.URL, Source: "claude-mcp"},
		}
		srv, err := New(pol, func(policy.Route) (map[string]string, error) { return nil, nil }, log.New(io.Discard, "", 0))
		if err != nil {
			t.Fatal(err)
		}
		srv.routeRT = up.Client().Transport
		return srv
	}
	post := func(srv *Server, route, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest("POST", "http://"+policy.RouteHost(route)+"/v1/messages", strings.NewReader(body)))
		return w
	}
	search := `{"tools":[{"type":"web_search_20250305","name":"web_search"}]}`

	w := post(newSrv(true), "anthropic", search)
	if w.Code != http.StatusForbidden || calls != 0 || w.Header().Get("X-Proxy-Error") != "blocked-by-sandboxai-policy" ||
		!strings.Contains(w.Body.String(), `"permission_error"`) || !strings.Contains(w.Body.String(), "sandboxai allow web-search") {
		t.Fatalf("strict search: %d, %d upstream calls, %q", w.Code, calls, w.Body.String())
	}
	if w := post(newSrv(true), "anthropic", `{"model":"m"}`); w.Code != http.StatusOK || gotBody != `{"model":"m"}` {
		t.Errorf("strict plain request: %d, upstream body %q", w.Code, gotBody)
	}
	if w := post(newSrv(false), "anthropic", search); w.Code != http.StatusOK || gotBody != search {
		t.Errorf("strict off: %d, upstream body %q", w.Code, gotBody)
	}
	// MCP routes carry JSON-RPC, not model requests: not inspected.
	if w := post(newSrv(true), "mcp-x", search); w.Code != http.StatusOK {
		t.Errorf("strict MCP route: %d", w.Code)
	}
	r := httptest.NewRequest("POST", "http://"+policy.RouteHost("anthropic")+"/v1/messages", strings.NewReader("x"))
	r.Header.Set("Content-Encoding", "gzip")
	w = httptest.NewRecorder()
	newSrv(true).ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("strict compressed body: %d, want 403", w.Code)
	}
}

// A tunnel to a route host (OpenAI's Responses WebSocket) is refused without a
// DENY line: strict mode could not check it, and clients fall back to HTTP.
func TestConnectRouteRefused(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "sk-real")
	pol := policy.Default(t.TempDir())
	if err := pol.AddRoute("openai"); err != nil {
		t.Fatal(err)
	}
	var logged strings.Builder
	srv, err := New(pol, func(policy.Route) (map[string]string, error) { return nil, nil }, log.New(&logged, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodConnect, "http://"+policy.RouteHost("openai")+":80", nil)
	req.Host = policy.RouteHost("openai") + ":80"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("status %d, want 403", rec.Code)
	}
	if strings.Contains(logged.String(), "DENY") {
		t.Errorf("logged a DENY: %s", logged.String())
	}
}

// In strict mode a WebSocket upgrade on a model route is refused: strict mode
// cannot check the frames, and the key would be added.
func TestRouteUpgradeRefused(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "sk-real")
	pol := policy.Default(t.TempDir())
	pol.Strict = true
	if err := pol.AddRoute("openai"); err != nil {
		t.Fatal(err)
	}
	called := false
	srv, err := New(pol, func(policy.Route) (map[string]string, error) { called = true; return nil, nil }, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	called = false
	req := httptest.NewRequest(http.MethodGet, "http://"+policy.RouteHost("openai")+"/v1/responses", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || called {
		t.Errorf("status %d, key read %v; want 403 without the key", rec.Code, called)
	}
}

// A model API redirect to its own host stays on the route (key added again,
// strict check again); the route's base path is kept; other paths leave it.
func TestModelRouteRedirect(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/old":
			http.Redirect(w, r, "https://"+r.Host+"/api/v1/new?x=1", http.StatusTemporaryRedirect)
		case "/api/v1/rel":
			w.Header().Set("Location", "/api/v1/new")
			w.WriteHeader(http.StatusFound)
		case "/api/v1/out":
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(http.StatusFound)
		}
	}))
	defer up.Close()
	pol := policy.Default(t.TempDir())
	pol.Network.Routes = []policy.Route{{Name: "anthropic", Upstream: up.URL + "/api", Header: "x-api-key", SecretFrom: "K"}}
	srv, err := New(pol, func(r policy.Route) (map[string]string, error) {
		return map[string]string{r.Header: "sk-real"}, nil
	}, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	srv.routeRT = up.Client().Transport
	rh := "http://" + policy.RouteHost("anthropic")
	for path, want := range map[string]string{
		"/v1/old": rh + "/v1/new?x=1",
		"/v1/rel": rh + "/v1/new",
		"/v1/out": up.URL + "/elsewhere",
	} {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest("POST", rh+path, strings.NewReader("{}")))
		if got := w.Header().Get("Location"); got != want {
			t.Errorf("%s: Location %q, want %q", path, got, want)
		}
	}
}

// Routes added after Validate meet the proxy's own check: an upper-case
// name would never match (RouteName lower-cases), a second one would
// silently replace the first.
func TestRouteNamesLowerUnique(t *testing.T) {
	for _, names := range [][]string{{"gw", "gw"}, {"GW"}} {
		pol := policy.Default(t.TempDir())
		for _, n := range names {
			pol.Network.Routes = append(pol.Network.Routes, policy.Route{Name: n, Upstream: "https://example.com"})
		}
		_, err := New(pol, func(policy.Route) (map[string]string, error) { return nil, nil }, log.New(io.Discard, "", 0))
		if err == nil || !strings.Contains(err.Error(), "lower case or used twice") {
			t.Errorf("routes %v: err %v", names, err)
		}
	}
}
