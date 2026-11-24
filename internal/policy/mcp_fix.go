package policy

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// MCPHostOnly is an MCP server in the host's ~/.claude.json that does not
// work inside as configured: kept on the host (env, or a literal secret the
// sync would copy in, gap G16), or an mcp-remote wrapper copied in whose
// ${VAR} headers are not set inside.
type MCPHostOnly struct {
	Scope string // "" = user scope, else the project path (Claude's local scope)
	Name  string
	// Inside: copied into the sandbox (fails to authenticate there), not
	// kept on the host.
	Inside bool
	// Fix: shell commands that back up ~/.claude.json and re-add the server
	// as an http server with headers, which works inside with the headers kept on the host
	// (mcpRoute). Empty when no safe fix is known.
	Fix []string
	// Notes: what changes with the fix or what is missing for it.
	Notes []string
}

// ClaudeMCPHostOnly lists the MCP servers that do not work inside as
// configured, sorted by scope and name, with a fix where one is known. Host
// side only (doctor).
func ClaudeMCPHostOnly(home string) []MCPHostOnly {
	b, err := os.ReadFile(filepath.Join(home, ".claude.json"))
	if err != nil {
		return nil
	}
	var cfg map[string]json.RawMessage
	if json.Unmarshal(b, &cfg) != nil {
		return nil
	}
	var out []MCPHostOnly
	for scope, servers := range mcpScopes(cfg) {
		for name, raw := range servers {
			if _, _, ok := mcpRoute(scope, name, raw); ok {
				continue
			}
			h := MCPHostOnly{Scope: scope, Name: name, Inside: !mcpHasSecrets(raw)}
			h.Fix, h.Notes = mcpRemoteFix(scope, name, raw)
			if h.Inside && len(h.Fix) == 0 {
				continue // copied in and nothing known to be wrong with it
			}
			out = append(out, h)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Scope != out[j].Scope {
			return out[i].Scope < out[j].Scope
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// mcpRemote is a stdio server that only runs mcp-remote against a URL with
// --header options: the same server as an http one with those headers.
type mcpRemote struct {
	rawURL  string
	url     *url.URL
	headers []string // "Name: value"
	env     map[string]string
}

// parseMCPRemote recognizes npx/bunx/pnpx mcp-remote (also behind Windows'
// `cmd /c`) and mcp-remote itself; ok is false for anything else, including
// mcp-remote options other than --header (no known http equivalent).
func parseMCPRemote(raw json.RawMessage) (mcpRemote, bool) {
	var s struct {
		Command string            `json:"command"`
		Args    []string          `json:"args"`
		Env     map[string]string `json:"env"`
	}
	if json.Unmarshal(raw, &s) != nil {
		return mcpRemote{}, false
	}
	cmd, args := s.Command, s.Args
	base := func(c string) string {
		c = strings.ToLower(filepath.Base(strings.ReplaceAll(c, `\`, "/")))
		for _, ext := range []string{".cmd", ".exe"} {
			c = strings.TrimSuffix(c, ext)
		}
		return c
	}
	if base(cmd) == "cmd" && len(args) > 1 && strings.EqualFold(args[0], "/c") {
		cmd, args = args[1], args[2:]
	}
	switch base(cmd) {
	case "npx", "bunx", "pnpx":
		for len(args) > 0 && (args[0] == "-y" || args[0] == "--yes") {
			args = args[1:]
		}
		if len(args) == 0 || (args[0] != "mcp-remote" && !strings.HasPrefix(args[0], "mcp-remote@")) {
			return mcpRemote{}, false
		}
		args = args[1:]
	case "mcp-remote":
	default:
		return mcpRemote{}, false
	}
	if len(args) == 0 {
		return mcpRemote{}, false
	}
	u, err := url.Parse(args[0])
	if err != nil || u.Host == "" {
		return mcpRemote{}, false
	}
	r := mcpRemote{rawURL: args[0], url: u, env: s.Env}
	for rest := args[1:]; len(rest) > 0; rest = rest[1:] {
		switch {
		case rest[0] == "--header" && len(rest) > 1:
			r.headers = append(r.headers, rest[1])
			rest = rest[1:]
		case strings.HasPrefix(rest[0], "--header="):
			r.headers = append(r.headers, strings.TrimPrefix(rest[0], "--header="))
		default:
			return mcpRemote{}, false
		}
	}
	return r, true
}

// headerRef is a header value that holds no literal secret: an optional
// scheme word (Bearer, Basic, Token) and one ${VAR}, no default (it could
// be a literal secret).
var headerRef = regexp.MustCompile(`^(?:[A-Za-z][A-Za-z0-9-]* )?\$\{([A-Za-z_][A-Za-z0-9_]*)\}$`)

// tokenLike: a URL path segment that looks like a key (long, letters and
// digits mixed), as some servers take one in the path.
var tokenLike = regexp.MustCompile(`^[A-Za-z0-9_\-.~]{20,}$`)

// literalSecret names where an mcp-remote wrapper may hold a literal secret
// (URL user, query, fragment or token-like path segment; a header value
// that is not just [Scheme ]${VAR}), or "".
func (r mcpRemote) literalSecret() string {
	if r.url.User != nil || r.url.RawQuery != "" || r.url.Fragment != "" {
		return "its URL has a user, query or fragment"
	}
	for _, seg := range strings.Split(r.url.Path, "/") {
		if tokenLike.MatchString(seg) && strings.ContainsAny(seg, "0123456789") &&
			strings.ContainsAny(strings.ToLower(seg), "abcdefghijklmnopqrstuvwxyz") {
			return "its URL path has a token-like part"
		}
	}
	for _, h := range r.headers {
		if _, v, ok := strings.Cut(h, ":"); !ok || !headerRef.MatchString(strings.TrimSpace(v)) {
			return "a header value is not just [Scheme ]${VAR}"
		}
	}
	return ""
}

// mcpRemoteLiteral: an mcp-remote wrapper with a literal secret in its args;
// the sync keeps it on the host (hard requirement 3). Looser than
// parseMCPRemote: any launcher and options, every --header value and URL.
func mcpRemoteLiteral(raw json.RawMessage) bool {
	var s struct {
		Args []string `json:"args"`
	}
	if json.Unmarshal(raw, &s) != nil || !slices.ContainsFunc(s.Args, func(a string) bool { return strings.Contains(a, "mcp-remote") }) {
		return false
	}
	r := mcpRemote{url: &url.URL{}}
	for i, a := range s.Args {
		switch {
		case a == "--header" && i+1 < len(s.Args):
			r.headers = append(r.headers, s.Args[i+1])
		case strings.HasPrefix(a, "--header="):
			r.headers = append(r.headers, strings.TrimPrefix(a, "--header="))
		case strings.HasPrefix(a, "https://") || strings.HasPrefix(a, "http://"):
			u, err := url.Parse(a)
			if err != nil {
				return true
			}
			if (mcpRemote{url: u}).literalSecret() != "" {
				return true
			}
		}
	}
	return r.literalSecret() != ""
}

// mcpRemoteFix returns the commands that re-add an mcp-remote wrapper as an
// http (or sse) server with the same headers, and notes. Never a command
// that would print a literal secret; each header variable must come from
// the host environment: Claude expands headers from its own environment,
// not from the server's env.
func mcpRemoteFix(scope, name string, raw json.RawMessage) ([]string, []string) {
	r, ok := parseMCPRemote(raw)
	if !ok || r.url.Scheme != "https" || len(r.headers) == 0 || strings.Contains(r.rawURL, "${") {
		return nil, nil // no headers: nothing to keep on the host, no route
	}
	if where := r.literalSecret(); where != "" {
		return nil, []string{where + ", which may be a secret: no command printed; move the secret into an environment variable (${VAR} in a header), then run doctor again"}
	}
	var notes []string
	for _, h := range r.headers {
		_, v, _ := strings.Cut(h, ":")
		v2 := headerRef.FindStringSubmatch(strings.TrimSpace(v))[1]
		if _, inServer := r.env[v2]; inServer {
			return nil, []string{"header variable " + v2 + " is set in the server's env: Claude takes header variables from its own environment, so export " + v2 + " in your shell instead, then run doctor again"}
		}
		if _, set := os.LookupEnv(v2); !set {
			notes = append(notes, v2+" is not set here: it must be in the environment you start claude and sandboxai from")
		}
	}
	claudeScope := "user"
	cd := ""
	if scope != "" {
		claudeScope = "local"
		cd = "cd " + ShellQuote(scope) + " && "
	}
	transport := "http"
	if strings.HasSuffix(strings.TrimSuffix(r.url.Path, "/"), "/sse") {
		transport = "sse"
	}
	notes = append(notes, "mcp-remote falls back between transports; if `claude mcp list` cannot connect afterwards, try --transport sse (or http)")
	add := cd + "claude mcp add --transport " + transport + " --scope " + claudeScope + " " + ShellQuote(name) + " " + ShellQuote(r.rawURL)
	for _, h := range r.headers {
		add += " --header " + ShellQuote(h)
	}
	if len(r.env) > 0 {
		var keys []string
		for k := range r.env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		notes = append(notes, "its env ("+strings.Join(keys, ", ")+") no longer applies: Claude Code connects itself, without mcp-remote")
	}
	notes = append(notes, "test it on the host with `claude mcp list`; to undo: cp ~/.claude.json.sandboxai-bak ~/.claude.json")
	return []string{"cp ~/.claude.json ~/.claude.json.sandboxai-bak", cd + "claude mcp remove --scope " + claudeScope + " " + ShellQuote(name), add}, notes
}
