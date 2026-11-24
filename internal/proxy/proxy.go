// Package proxy is the SandboxAI egress proxy. It is the sandbox's only way
// out to the network and the only place real credentials exist.
//
//   - CONNECT / absolute-URL requests: allowed only for allow-listed hosts,
//     on ports 443 and 80 unless an entry names another port (HTTPS is
//     passed through untouched, no TLS interception).
//   - Routes: requests to http://<name>.sandboxai.internal/... are forwarded to
//     a fixed upstream with the real API key added by the proxy. The agent is
//     pointed at the route via a base-URL env var and only ever holds a
//     placeholder key.
//   - Loopback, link-local, private-network and cloud-metadata destinations
//     are always refused.
//   - Every request needs the per-run token (Proxy-Authorization). Only srt
//     holds it (parentProxy URL), so another sandbox that may connect to
//     localhost (local ports) cannot use this run's allow list or keys.
//   - Strict mode: model API requests that use the provider's server-side web
//     tools are refused (see serverTool).
package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rainan16/sandboxai/internal/policy"
)

type Server struct {
	allow  []string
	routes map[string]route
	log    *log.Logger
	srv    *http.Server
	// strict refuses server-side web tools on routes; webSearch exempts search.
	strict, webSearch bool
	// direct carries plain-HTTP requests to allowed hosts; it dials through
	// dial, so internal addresses stay refused. Shared to reuse connections.
	direct *http.Transport
	// token is the per-run proxy password; Serve refuses requests without it.
	token string
	// workdir holds the repo whose objects prove a push is a fast-forward.
	workdir string
	// routeRT carries route requests upstream; nil is http.DefaultTransport.
	// Tests point it at their TLS server.
	routeRT http.RoundTripper
}

type route struct {
	upstream *url.URL
	headers  func() (map[string]string, error) // real credentials, host side only
	addHdr   string
	addVal   string
	modelAPI bool // a model API (not an MCP server): strict mode inspects its requests
	// git route (gap F46): host and allowed OWNER/REPO paths, lower case.
	gitHost  string
	gitRepos []string
}

// New builds a proxy from the policy. headers(route) returns the credential
// headers from the host (environment, OS keychain, agent config); they are
// never passed to the sandbox. It is called once at start (fail early) and
// again for every request, so a token refreshed on the host is picked up.
func New(pol policy.Policy, headers func(policy.Route) (map[string]string, error), logger *log.Logger) (*Server, error) {
	s := &Server{allow: pol.Network.AllowDomains, routes: map[string]route{}, log: logger,
		strict: pol.Strict, webSearch: pol.AllowWebSearch, workdir: pol.Workdir}
	tok := make([]byte, 32)
	if _, err := rand.Read(tok); err != nil {
		return nil, err
	}
	s.token = hex.EncodeToString(tok)
	s.direct = &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		h, p, _ := net.SplitHostPort(addr)
		return s.dial(ctx, h, p)
	}}
	for _, r := range pol.Network.Routes {
		u, err := url.Parse(r.Upstream)
		if err != nil || u.Scheme != "https" {
			return nil, fmt.Errorf("route %s: upstream must be https URL", r.Name)
		}
		// Routes added after Validate (presets, git, MCP) land here too:
		// RouteName lower-cases the request host, so an upper-case name
		// would be dead, and a second one would silently replace the first.
		if _, dup := s.routes[r.Name]; dup || r.Name != strings.ToLower(r.Name) {
			return nil, fmt.Errorf("route %q: name not lower case or used twice", r.Name)
		}
		r := r
		if _, err := headers(r); err != nil {
			return nil, fmt.Errorf("route %s: %w", r.Name, err)
		}
		s.routes[r.Name] = route{upstream: u, headers: func() (map[string]string, error) { return headers(r) }, addHdr: r.AddHeader, addVal: r.AddValue,
			modelAPI: r.Source != "claude-mcp" && r.Source != "git-credential", gitHost: r.GitHost, gitRepos: r.GitRepos}
	}
	return s, nil
}

// user is the user name that goes with the token in the proxy URL.
const user = "sandboxai"

// URL is the proxy's URL with this run's credentials, for srt's parentProxy
// setting (srt sends them as Proxy-Authorization) only: it must never reach
// the sandbox. addr is the listener's.
func (s *Server) URL(addr string) string { return "http://" + user + ":" + s.token + "@" + addr }

// serverLog takes http.Server's messages: a handler panic, and the first
// accept error (out of file descriptors: retried, logged on every retry),
// go to stderr, shown without -v; the rest to the run's log, not over the
// agent's TUI. stderr nil is os.Stderr.
type serverLog struct {
	log         *log.Logger
	stderr      io.Writer
	acceptShown *atomic.Bool
}

func (l serverLog) Write(p []byte) (int, error) {
	accept := bytes.Contains(p, []byte("http: Accept error"))
	if bytes.Contains(p, []byte("http: panic serving")) || (accept && l.acceptShown != nil && !l.acceptShown.Swap(true)) {
		w := l.stderr
		if w == nil {
			w = os.Stderr
		}
		_, err := w.Write(append([]byte("sandboxai proxy: "), p...))
		return len(p), err
	}
	l.log.Print(string(p))
	return len(p), nil
}

// Serve accepts connections on l until ctx is done. Every request must carry
// the token.
func (s *Server) Serve(ctx context.Context, l net.Listener) {
	s.srv = &http.Server{Handler: http.HandlerFunc(s.authed), ReadHeaderTimeout: 30 * time.Second,
		ErrorLog: log.New(serverLog{log: s.log, acceptShown: new(atomic.Bool)}, "", 0)}
	go func() { <-ctx.Done(); s.srv.Close(); s.direct.CloseIdleConnections() }()
	_ = s.srv.Serve(l)
}

// authed lets a request through only with this run's token. The port is on
// the host's localhost, where other local processes (a sandbox with local
// ports allowed) can connect too.
func (s *Server) authed(w http.ResponseWriter, r *http.Request) {
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+s.token))
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Proxy-Authorization")), []byte(want)) != 1 {
		s.log.Printf("DENY %s (no proxy token: not from this run's sandbox)", r.Host)
		w.Header().Set("Proxy-Authenticate", `Basic realm="sandboxai"`)
		http.Error(w, "sandboxai proxy: this proxy belongs to another sandbox run", http.StatusProxyAuthRequired)
		return
	}
	r.Header.Del("Proxy-Authorization")
	s.ServeHTTP(w, r)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		s.connect(w, r)
	case r.URL.IsAbs():
		s.forward(w, r)
	default:
		http.Error(w, "sandboxai proxy: unknown request", http.StatusBadRequest)
	}
}

func (s *Server) serveRoute(w http.ResponseWriter, r *http.Request, name, path string) {
	rt, ok := s.routes[name]
	if !ok {
		http.Error(w, "sandboxai proxy: unknown route "+name, http.StatusNotFound)
		return
	}
	if rt.gitHost != "" {
		s.serveGit(w, r, name, path, rt)
		return
	}
	if s.strict && rt.modelAPI && r.Header.Get("Upgrade") != "" {
		// A WebSocket (OpenAI Responses) carries tools in frames that strict
		// mode cannot check. Clients fall back to plain requests.
		s.log.Printf("DENY route %s: WebSocket upgrade (strict mode cannot check it)", name)
		blocked(w, "WebSocket on a model API cannot be checked in strict mode")
		return
	}
	if s.strict && rt.modelAPI && r.Method == http.MethodPost {
		if why := s.inspect(r); why != "" {
			s.log.Printf("DENY route %s: %s (strict mode)", name, why)
			apiBlocked(w, why)
			return
		}
	}
	creds, err := rt.headers()
	if err != nil {
		s.log.Printf("DENY route %s: %v", name, err)
		if rt.modelAPI {
			// E.g. the host's Claude login expired mid-run. Claude Code
			// retries 401 and 5xx for minutes; a 403 ends the request and
			// shows the message (checked with Claude Code 2.1.311).
			// Not a policy block (the sandbox note says 403 means one): own marker.
			w.Header().Set("X-Proxy-Error", "host-credential-unavailable")
			apiError(w, http.StatusForbidden, "authentication_error", "sandboxai proxy: no credential for this API on the host: "+err.Error())
			return
		}
		http.Error(w, "sandboxai proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	s.log.Printf("route %s %s /%s", name, r.Method, path)
	s.proxyRoute(w, r, rt, path, creds)
}

// proxyRoute forwards a route request to its upstream with creds.
func (s *Server) proxyRoute(w http.ResponseWriter, r *http.Request, rt route, path string, creds map[string]string) {
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = rt.upstream.Scheme
			pr.Out.URL.Host = rt.upstream.Host
			pr.Out.URL.Path = strings.TrimSuffix(rt.upstream.Path, "/") + "/" + path
			pr.Out.Host = rt.upstream.Host
			// Drop whatever the agent sent and set the real credential.
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Del("X-Api-Key")
			for k, v := range creds {
				pr.Out.Header.Set(k, v)
			}
			if rt.addHdr != "" && !strings.Contains(pr.Out.Header.Get(rt.addHdr), rt.addVal) {
				if old := pr.Out.Header.Get(rt.addHdr); old != "" {
					pr.Out.Header.Set(rt.addHdr, old+","+rt.addVal)
				} else {
					pr.Out.Header.Set(rt.addHdr, rt.addVal)
				}
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if loc := resp.Header.Get("Location"); loc != "" {
				resp.Header.Set("Location", routeLocation(loc, resp.Request.URL, rt.upstream, r.Host))
			}
			return nil
		},
		Transport:     s.routeRT,
		FlushInterval: -1, // stream SSE responses immediately
		// The agent gets the reason in the 502 body, as on forward(); the log
		// (shown with -v) is the run's, not the global one: that writes to
		// stderr, over the agent's TUI ("read error during body copy" when
		// an upstream stream resets).
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			s.log.Printf("route upstream %s: %v", rt.upstream.Host, err)
			http.Error(w, "sandboxai proxy: upstream "+rt.upstream.Host+": "+err.Error(), http.StatusBadGateway)
		},
		ErrorLog: s.log,
	}
	rp.ServeHTTP(w, r)
}

// routeLocation keeps a redirect to the route's own upstream on the route:
// GitLab answers a repo URL without ".git" with a 301 to
// https://gitlab.com/…/repo.git/…, which git would follow straight to the
// host, past the route's filter and without the credential. A relative
// Location is resolved against the upstream request URL req first. Other
// hosts stay as they are (the allow list decides there); an upstream path
// outside the route's base becomes absolute, since the route cannot reach it.
func routeLocation(loc string, req, up *url.URL, routeHost string) string {
	ref, err := url.Parse(loc)
	if err != nil {
		return loc
	}
	u := req.ResolveReference(ref)
	if !strings.EqualFold(u.Scheme, up.Scheme) || !strings.EqualFold(originHost(u), originHost(up)) {
		return loc
	}
	// Escaped paths: decoding would turn a %2F into a path separator.
	base, path := strings.TrimSuffix(up.EscapedPath(), "/"), u.EscapedPath()
	rest, ok := strings.CutPrefix(path, base+"/")
	switch {
	case path == base:
		rest = ""
	case !ok:
		return u.String()
	}
	out := "http://" + routeHost + "/" + rest
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out
}

// originHost is u's host without the scheme's default port.
func originHost(u *url.URL) string {
	if u.Port() != "" && u.Port() == defaultPort(u.Scheme) {
		return u.Hostname()
	}
	return u.Host
}

// defaultPort is the port a URL of this scheme uses when it names none.
func defaultPort(scheme string) string {
	if strings.EqualFold(scheme, "https") || strings.EqualFold(scheme, "wss") {
		return "443"
	}
	return "80"
}

// urlPort is u's port, or its scheme's default.
func urlPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	return defaultPort(u.Scheme)
}

func (s *Server) connect(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if name, ok := policy.RouteName(host); ok && err == nil {
		// A route is not a host: it only answers plain requests, so a tunnel
		// (e.g. OpenAI's Responses WebSocket over ws://) cannot work.
		// Clients fall back to plain requests; no policy block, no DENY.
		s.log.Printf("route %s: tunnel refused, client falls back to HTTP", name)
		http.Error(w, "sandboxai proxy: routes take plain HTTP requests, no tunnels", http.StatusForbidden)
		return
	}
	if err != nil {
		s.deny(w, r.Host, "")
		return
	}
	if !s.allowed(host, port) {
		s.deny(w, host, port)
		return
	}
	dst, err := s.dial(r.Context(), host, port)
	if err != nil {
		s.dialError(w, r.Host, err)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		dst.Close()
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	src, buf, err := hj.Hijack()
	if err != nil {
		dst.Close()
		return
	}
	s.log.Printf("connect %s", r.Host)
	_, _ = src.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	if n := buf.Reader.Buffered(); n > 0 {
		b, _ := buf.Reader.Peek(n)
		_, _ = dst.Write(b)
	}
	go func() { _, _ = io.Copy(dst, src); dst.Close() }()
	_, _ = io.Copy(src, dst)
	src.Close()
}

func (s *Server) forward(w http.ResponseWriter, r *http.Request) {
	port := urlPort(r.URL)
	if name, ok := policy.RouteName(r.URL.Hostname()); ok {
		// Routes are plain http://NAME.sandboxai.internal; srt passes
		// them on port 80 only.
		if port != "80" {
			s.log.Printf("route %s: port %s refused", name, port)
			blocked(w, "routes answer on port 80 only")
			return
		}
		s.serveRoute(w, r, name, strings.TrimPrefix(r.URL.Path, "/"))
		return
	}
	if !s.allowed(r.URL.Hostname(), port) {
		s.deny(w, r.URL.Hostname(), port)
		return
	}
	s.log.Printf("http %s %s", r.Method, r.URL.Host)
	rp := &httputil.ReverseProxy{
		Rewrite:      func(pr *httputil.ProxyRequest) { pr.Out.URL = r.URL },
		Transport:    s.direct,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) { s.dialError(w, r.URL.Host, err) },
		ErrorLog:     s.log,
	}
	rp.ServeHTTP(w, r)
}

// deny answers a host outside the allow list. The status line, header and
// body all say it is a deliberate policy block, so the agent does not take it
// for an outage and retry or work around it.
// port "" means the request named none (a malformed CONNECT).
func (s *Server) deny(w http.ResponseWriter, host, port string) {
	target := host
	if port != "" {
		target = net.JoinHostPort(host, port)
	}
	s.log.Printf("DENY %s (not in allow list; add with --allow-net or `sandboxai allow net`)", target)
	// Name the port only when the host itself is listed (with another port):
	// for an unlisted host the fix is the host, not one port of it.
	if port == "" || !s.hostListed(host) {
		blocked(w, host+" is not on the allow list; the user can allow it on the host with `sandboxai allow net "+host+"`")
		return
	}
	blocked(w, "port "+port+" of "+host+" is not on the allow list (a host entry opens ports 443 and 80 only); the user can allow it on the host with `sandboxai allow net "+net.JoinHostPort(host, port)+"`")
}

// dialError answers a failed upstream connection: 403 for an address the
// proxy always refuses, 502 for a real network error.
func (s *Server) dialError(w http.ResponseWriter, host string, err error) {
	var be *blockedAddrError
	if errors.As(err, &be) {
		s.log.Printf("DENY %s (%v)", host, err)
		blocked(w, err.Error()+"; internal addresses are never reachable from the sandbox")
		return
	}
	http.Error(w, err.Error(), http.StatusBadGateway)
}

func blocked(w http.ResponseWriter, why string) {
	w.Header().Set("X-Proxy-Error", "blocked-by-sandboxai-policy")
	http.Error(w, "blocked by sandbox policy (deliberate, not a network error): "+why, http.StatusForbidden)
}

// inspect reads a model API request body in strict mode and returns why it
// is refused, or "". The body is put back for forwarding.
func (s *Server) inspect(r *http.Request) string {
	if enc := r.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		return "compressed request body (" + enc + ") cannot be checked"
	}
	body, err := io.ReadAll(r.Body)
	r.Body.Close()
	if err != nil {
		return "request body unreadable: " + err.Error()
	}
	r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	return serverTool(body, s.webSearch)
}

// serverTool returns why a model API request body is refused in strict mode,
// or "". Refused: tools the provider runs on its own servers, whose traffic
// never passes this proxy: web search (Anthropic web_search_*, OpenAI
// web_search*) unless allowSearch, web fetch (web_fetch_*), and Anthropic's
// MCP connector (mcp_servers). The agent can craft this body itself (it has
// the route URL), so parsing fails closed: a JSON body that is not a clean
// object, a duplicate key or a malformed tools list is refused, since the
// provider might read it differently. Non-JSON bodies (file uploads) pass;
// they cannot carry tools.
func serverTool(body []byte, allowSearch bool) string {
	trimmed := bytes.TrimLeft(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")), " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ""
	}
	top, err := jsonObject(trimmed)
	if err != nil {
		return "request body cannot be checked: " + err.Error()
	}
	if v, ok := top["mcp_servers"]; ok && !emptyJSON(v) {
		return "the MCP connector (mcp_servers) reaches servers outside the allow list"
	}
	raw, ok := top["tools"]
	if !ok || emptyJSON(raw) {
		return ""
	}
	var tools []json.RawMessage
	if err := json.Unmarshal(raw, &tools); err != nil {
		return "tools list cannot be checked: " + err.Error()
	}
	for _, t := range tools {
		obj, err := jsonObject(t)
		if err != nil {
			return "tool entry cannot be checked: " + err.Error()
		}
		var typ string
		if v, ok := obj["type"]; ok {
			if err := json.Unmarshal(v, &typ); err != nil {
				return "tool type cannot be checked"
			}
		}
		switch {
		case strings.HasPrefix(typ, "web_fetch"):
			return "server-side web fetch (" + typ + ") reaches hosts outside the allow list"
		case strings.HasPrefix(typ, "web_search") && !allowSearch:
			return "server-side web search (" + typ + ") reaches hosts outside the allow list; the user can allow it with `sandboxai allow web-search`"
		}
	}
	return ""
}

// jsonObject decodes one JSON object into its members and rejects duplicate
// keys (decoders disagree on which one wins) and trailing data.
func jsonObject(b []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k, _ := t.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("duplicate key %q", k)
		}
		out[k] = v
	}
	if _, err := dec.Token(); err != nil { // closing }
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON object")
	}
	return out, nil
}

// emptyJSON: null, [] or {}.
func emptyJSON(v json.RawMessage) bool {
	var x any
	if json.Unmarshal(v, &x) != nil {
		return false
	}
	switch x := x.(type) {
	case nil:
		return true
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

// apiBlocked answers a refused model API request in the provider's error
// shape (Anthropic; OpenAI clients read error.message too), so the agent
// shows the reason. 403 is not retried by the SDKs.
func apiBlocked(w http.ResponseWriter, why string) {
	w.Header().Set("X-Proxy-Error", "blocked-by-sandboxai-policy")
	apiError(w, http.StatusForbidden, "permission_error", "blocked by sandbox policy (deliberate, not a network error): "+why)
}

// apiError writes an error in the model API's shape.
func apiError(w http.ResponseWriter, status int, typ, msg string) {
	b, _ := json.Marshal(map[string]any{"type": "error", "error": map[string]string{"type": typ, "message": msg}})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// blockedAddrError: the host resolves to an address the proxy always refuses.
type blockedAddrError struct {
	host string
	ip   net.IP
}

func (e *blockedAddrError) Error() string {
	return fmt.Sprintf("%s resolves to internal address %s", e.host, e.ip)
}

// hostListed reports whether an entry allows host on some port, so a
// refusal names the port, not the host, as the reason.
func (s *Server) hostListed(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, a := range s.allow {
		if policy.HostMatches(a, host) {
			return true
		}
	}
	return false
}

func (s *Server) allowed(host, port string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, a := range s.allow {
		if policy.DomainAllows(a, host, port) {
			return true
		}
	}
	return false
}

// dial resolves once, refuses the host if any address is internal, and
// connects to the resolved IPs in order (e.g. IPv6 first, then IPv4).
func (s *Server) dial(ctx context.Context, host, port string) (net.Conn, error) {
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("resolve %s: %v", host, err)
	}
	for _, ip := range ips {
		if blockedIP(ip.IP) {
			return nil, &blockedAddrError{host, ip.IP}
		}
	}
	return dialFirst(ctx, ips, port)
}

// dialFirst connects to the first reachable IP and returns the last error if none is.
func dialFirst(ctx context.Context, ips []net.IPAddr, port string) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	var err error
	for _, ip := range ips {
		var c net.Conn
		if c, err = d.DialContext(ctx, "tcp", net.JoinHostPort(ip.IP.String(), port)); err == nil {
			return c, nil
		}
	}
	return nil, err
}

// cgnat is 100.64.0.0/10 (carrier-grade NAT, also Tailscale addresses).
var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// nat64 is the well-known NAT64 prefix 64:ff9b::/96 (RFC 6052): the last four
// bytes are an IPv4 address the NAT64 gateway connects to. nat64Local is the
// local-use prefix 64:ff9b:1::/48 (RFC 8215), never public, its IPv4 position
// depends on the operator's prefix length.
var (
	nat64      = &net.IPNet{IP: net.ParseIP("64:ff9b::"), Mask: net.CIDRMask(96, 128)}
	nat64Local = &net.IPNet{IP: net.ParseIP("64:ff9b:1::"), Mask: net.CIDRMask(48, 128)}
)

// blockedIP refuses everything that is not the public internet: loopback,
// link-local, cloud metadata, and private networks (RFC 1918, IPv6 ULA,
// CGNAT/VPN), also behind a NAT64 prefix. An allowed domain that resolves to
// a LAN address (DNS rebinding, split-horizon DNS) must not reach the user's
// network.
func blockedIP(ip net.IP) bool {
	if nat64Local.Contains(ip) {
		return true
	}
	if ip.To4() == nil && nat64.Contains(ip) {
		return blockedIP(net.IP(ip.To16()[12:16]))
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() ||
		ip.IsPrivate() || ip.IsMulticast() || cgnat.Contains(ip) {
		return true
	}
	for _, m := range []string{"100.100.100.200", "192.0.0.192"} { // Alibaba / Oracle metadata
		if ip.Equal(net.ParseIP(m)) {
			return true
		}
	}
	return false
}
