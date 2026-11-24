package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// syncClaudeConfig gives sandboxed Claude Code its own global config,
// ~/.claude/.claude.json (gap G15). The host's ~/.claude.json holds mcpServers
// and per-project trust, which the host Claude Code acts on outside the
// sandbox, so the agent must not write it. The first run copies the host file
// without MCP servers; every run then refreshes host-owned keys (see
// hostOwned) and syncs MCP servers (see syncMCP). Nothing is copied back:
// sandbox state (onboarding, project trust, MCP servers added inside) stays
// with sandboxed runs. It returns the proxy routes for MCP servers whose
// headers the host adds.
func syncClaudeConfig(home string) []Route {
	hostRaw, err := os.ReadFile(filepath.Join(home, ".claude.json"))
	if err != nil {
		return nil
	}
	var host map[string]json.RawMessage
	if json.Unmarshal(hostRaw, &host) != nil {
		return nil
	}
	dst := filepath.Join(home, ".claude", ".claude.json")
	var own map[string]json.RawMessage
	ownRaw, err := os.ReadFile(dst)
	seed := errors.Is(err, fs.ErrNotExist)
	switch {
	case seed:
		if os.MkdirAll(filepath.Dir(dst), 0o700) != nil || json.Unmarshal(hostRaw, &own) != nil {
			return nil
		}
		stripMCP(own)
	case err != nil || json.Unmarshal(ownRaw, &own) != nil:
		return nil
	}

	changed := seed
	for k, v := range host {
		if hostOwned(k) && !sameJSON(own[k], v) {
			own[k] = v
			changed = true
		}
	}
	statePath := filepath.Join(home, ".local", "state", "sandboxai", "claude-mcp.json")
	state, routes, notes, mcpChanged, stateChanged := syncMCP(host, own, statePath)
	if !changed && !mcpChanged {
		if stateChanged {
			writeMCPState(statePath, state)
		}
		return routes
	}
	// Claude Code's own lock: skip the refresh while a sandboxed session saves.
	lock := dst + ".lock"
	if !seed {
		if os.Mkdir(lock, 0o700) != nil {
			return routes
		}
		defer os.Remove(lock)
	}
	b, err := json.MarshalIndent(own, "", "  ")
	if err != nil || !writeClaudeConfig(dst, b) {
		return routes
	}
	for _, n := range notes {
		fmt.Fprintln(os.Stderr, "sandboxai: "+n)
	}
	writeMCPState(statePath, state)
	return routes
}

// hostOwned reports whether a ~/.claude.json key follows the host: the login
// account and caches the host refreshes but the sandbox cannot (nonessential
// traffic is off inside): feature flags, model lists, usage.
func hostOwned(key string) bool {
	return key == "oauthAccount" || strings.HasPrefix(key, "cached") || strings.HasSuffix(key, "Cache")
}

// mcpState records which MCP servers sandboxai put into the sandbox config,
// per scope ("" = user, else the project path), so servers removed on the host
// are removed inside too. It lives under the hidden home, out of the agent's reach.
type mcpState map[string][]string

// syncMCP copies the host's MCP servers (user scope and each project's local
// scope) into the sandbox config. Host entries win on a name clash; servers
// added inside are kept; servers sandboxai placed earlier and the host no
// longer has are removed. Remote servers with headers go through a proxy
// route that adds the headers on the host (see mcpRoute); other servers with
// env or headers stay on the host: those usually hold tokens, and the agent
// must never see one (ADR 0005). It also reports whether the state differs
// from the saved one.
func syncMCP(host, own map[string]json.RawMessage, statePath string) (state mcpState, routes []Route, notes []string, changed, stateChanged bool) {
	var prev mcpState
	b, err := os.ReadFile(statePath)
	firstSync := errors.Is(err, fs.ErrNotExist)
	if err == nil {
		_ = json.Unmarshal(b, &prev)
	}
	hostScopes, ownScopes := mcpScopes(host), mcpScopes(own)
	scopes := map[string]bool{}
	for s := range hostScopes {
		scopes[s] = true
	}
	for s := range prev {
		scopes[s] = true
	}
	state = mcpState{}
	for scope := range scopes {
		hs, ow := hostScopes[scope], ownScopes[scope]
		placed := prev[scope]
		if firstSync {
			// Before the state file existed the first-run copy took servers as
			// they were: treat entries identical to the host's as placed.
			for name, v := range ow {
				if sameJSON(v, hs[name]) {
					placed = append(placed, name)
				}
			}
		}
		next := map[string]json.RawMessage{}
		for name, v := range ow {
			if !slices.Contains(placed, name) {
				next[name] = v
			}
		}
		var names []string
		for name, v := range hs {
			if r, entry, ok := mcpRoute(scope, name, v); ok {
				routes = append(routes, r)
				v = entry
			} else if mcpHasSecrets(v) {
				notes = append(notes, fmt.Sprintf("MCP server %q stays on the host (its env, headers or args may hold secrets)", name))
				continue
			}
			next[name] = v
			names = append(names, name)
		}
		if len(names) > 0 {
			slices.Sort(names)
			state[scope] = names
		}
		if !sameServers(ow, next) {
			setMCPScope(own, scope, next)
			changed = true
		}
	}
	slices.Sort(notes)
	stateChanged = firstSync || len(state) != len(prev)
	for scope, names := range state {
		stateChanged = stateChanged || !slices.Equal(names, prev[scope])
	}
	slices.SortFunc(routes, func(a, b Route) int { return strings.Compare(a.Name, b.Name) })
	return state, routes, notes, changed, stateChanged
}

// mcpServer is the part of an MCP server entry sandboxai reads.
type mcpServer struct {
	Type    string            `json:"type"`
	URL     string            `json:"url"`
	Env     map[string]any    `json:"env"`
	Headers map[string]string `json:"headers"`
}

// mcpRoute handles a remote (http/sse) server with headers: the sandbox entry
// points at http://mcp-<hash>.sandboxai.internal/<path> without headers, and
// the returned route forwards to the real host, where the proxy adds the
// headers read from the host config per request (gap G16).
func mcpRoute(scope, name string, raw json.RawMessage) (Route, json.RawMessage, bool) {
	var s mcpServer
	if json.Unmarshal(raw, &s) != nil || len(s.Headers) == 0 || len(s.Env) > 0 ||
		(s.Type != "http" && s.Type != "sse") || strings.Contains(s.URL, "${") {
		return Route{}, nil, false
	}
	u, err := url.Parse(s.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return Route{}, nil, false
	}
	sum := sha256.Sum256([]byte(scope + "\x00" + name))
	r := Route{
		Name:      "mcp-" + hex.EncodeToString(sum[:5]),
		Upstream:  "https://" + u.Host,
		Source:    "claude-mcp",
		MCPScope:  scope,
		MCPServer: name,
	}
	var entry map[string]json.RawMessage
	if json.Unmarshal(raw, &entry) != nil {
		return Route{}, nil, false
	}
	delete(entry, "headers")
	in := url.URL{Scheme: "http", Host: RouteHost(r.Name), Path: u.Path, RawPath: u.RawPath, RawQuery: u.RawQuery}
	entry["url"], _ = json.Marshal(in.String())
	b, err := json.Marshal(entry)
	return r, b, err == nil
}

// ClaudeMCPHeaders reads the headers of an MCP server from the host's
// ~/.claude.json, with ${VAR} and ${VAR:-default} expanded from the host
// environment as Claude Code does. Host side only.
func ClaudeMCPHeaders(home, scope, name string) (map[string]string, error) {
	b, err := os.ReadFile(filepath.Join(home, ".claude.json"))
	if err != nil {
		return nil, err
	}
	var cfg map[string]json.RawMessage
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, err
	}
	var s mcpServer
	if raw, ok := mcpScopes(cfg)[scope][name]; !ok || json.Unmarshal(raw, &s) != nil {
		return nil, fmt.Errorf("MCP server %q is no longer in the host's ~/.claude.json", name)
	}
	out := map[string]string{}
	for k, v := range s.Headers {
		var missing string
		out[k] = envRef.ReplaceAllStringFunc(v, func(ref string) string {
			m := envRef.FindStringSubmatch(ref)
			if val, ok := os.LookupEnv(m[1]); ok {
				return val
			}
			if m[2] == "" && missing == "" {
				missing = m[1]
			}
			return strings.TrimPrefix(m[2], ":-")
		})
		if missing != "" {
			return nil, fmt.Errorf("MCP server %q: header %s uses ${%s}, which is not set on the host", name, k, missing)
		}
	}
	return out, nil
}

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(:-[^}]*)?\}`)

func writeMCPState(path string, state mcpState) {
	if b, err := json.Marshal(state); err == nil && os.MkdirAll(filepath.Dir(path), 0o700) == nil {
		writeClaudeConfig(path, b)
	}
}

// mcpScopes returns the mcpServers maps of a config, keyed by scope.
func mcpScopes(cfg map[string]json.RawMessage) map[string]map[string]json.RawMessage {
	out := map[string]map[string]json.RawMessage{}
	var user map[string]json.RawMessage
	if json.Unmarshal(cfg["mcpServers"], &user) == nil && len(user) > 0 {
		out[""] = user
	}
	var projects map[string]map[string]json.RawMessage
	_ = json.Unmarshal(cfg["projects"], &projects)
	for path, p := range projects {
		var servers map[string]json.RawMessage
		if json.Unmarshal(p["mcpServers"], &servers) == nil && len(servers) > 0 {
			out[path] = servers
		}
	}
	return out
}

func setMCPScope(cfg map[string]json.RawMessage, scope string, servers map[string]json.RawMessage) {
	b, _ := json.Marshal(servers)
	if scope == "" {
		cfg["mcpServers"] = b
		return
	}
	var projects map[string]map[string]json.RawMessage
	_ = json.Unmarshal(cfg["projects"], &projects)
	if projects == nil {
		projects = map[string]map[string]json.RawMessage{}
	}
	if projects[scope] == nil {
		projects[scope] = map[string]json.RawMessage{}
	}
	projects[scope]["mcpServers"] = b
	cfg["projects"], _ = json.Marshal(projects)
}

// stripMCP drops all MCP servers; syncMCP adds back the ones without secrets.
func stripMCP(cfg map[string]json.RawMessage) {
	for scope := range mcpScopes(cfg) {
		setMCPScope(cfg, scope, map[string]json.RawMessage{})
	}
}

// mcpHasSecrets: the server stays on the host (env or headers it cannot
// route, or an mcp-remote wrapper with a literal secret in its args).
func mcpHasSecrets(server json.RawMessage) bool {
	var s struct {
		Env     map[string]any `json:"env"`
		Headers map[string]any `json:"headers"`
	}
	return json.Unmarshal(server, &s) != nil || len(s.Env) > 0 || len(s.Headers) > 0 || mcpRemoteLiteral(server)
}

func sameServers(a, b map[string]json.RawMessage) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if !sameJSON(v, b[k]) {
			return false
		}
	}
	return true
}

func sameJSON(a, b json.RawMessage) bool {
	var ca, cb bytes.Buffer
	return json.Compact(&ca, a) == nil && json.Compact(&cb, b) == nil && bytes.Equal(ca.Bytes(), cb.Bytes())
}

func writeClaudeConfig(dst string, b []byte) bool {
	// Not a fixed temp name: ~/.claude is writable inside, so the agent could
	// plant a symlink there that the host would write through.
	return writeAtomic(dst, b) == nil
}
