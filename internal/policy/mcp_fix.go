package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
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
	// For `doctor --fix-mcp`, set with Fix: the server's current entry (for
	// rollback), the routable one replacing it, and where Claude keeps it
	// (ClaudeScope "user" or "local"; Dir is the project for "local").
	Old, New    json.RawMessage
	ClaudeScope string
	Dir         string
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
			mcpRemoteFix(&h, raw)
			if h.Inside && len(h.Fix) == 0 && len(h.Notes) == 0 {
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

// secretParam: a query parameter named like a credential.
var secretParam = regexp.MustCompile(`(?i)key|token|secret|pass|auth|sig|cred`)

// plainHeader: headers known to carry no secret. Fail closed (hard
// requirement 3): any other name counts as one, X-Tenant: abc123 too.
var plainHeader = regexp.MustCompile(`(?i)^(accept|content-type|user-agent|cache-control|mcp-protocol-version)$`)

// plainValue: what such a header plainly holds (application/json,
// 2025-06-18, no-cache, max-age=0): lower case, short, no ${ (a default
// could be a secret). Mixed case (base64, Mozilla/5.0) counts as a secret.
var plainValue = regexp.MustCompile(`^[a-z0-9.*/+;=, -]{0,64}$`)

// headerLiteral: a "Name: value" header that may hold a literal secret:
// anything but [Scheme ]${VAR} or a plainHeader with a plainValue whose
// words (at space , ;) over 10 characters have no digit (2025-06-18 has 10).
// No colon counts: it cannot be read.
func headerLiteral(h string) bool {
	k, v, ok := strings.Cut(h, ":")
	if !ok {
		return true
	}
	v = strings.TrimSpace(v)
	if headerRef.MatchString(v) {
		return false
	}
	mixed := func(w string) bool { return len(w) > 10 && strings.ContainsAny(w, "0123456789") }
	return !plainHeader.MatchString(strings.TrimSpace(k)) || !plainValue.MatchString(v) ||
		slices.ContainsFunc(strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(" ,;", r) }), mixed)
}

// isToken: long, letters and digits mixed (an API key, not a word).
func isToken(s string) bool {
	return tokenLike.MatchString(s) && strings.ContainsAny(s, "0123456789") &&
		strings.ContainsAny(strings.ToLower(s), "abcdefghijklmnopqrstuvwxyz")
}

// literalSecret names where an mcp-remote wrapper may hold a literal secret
// (URL user, token-like path segment or query value; a header per
// headerLiteral), or "". strict (a command doctor prints) also counts any
// query or fragment.
func (r mcpRemote) literalSecret(strict bool) string {
	if r.url.User != nil {
		return "its URL has a user"
	}
	if strict && (r.url.RawQuery != "" || r.url.Fragment != "") {
		return "its URL has a query or fragment"
	}
	for k, vs := range r.url.Query() {
		if secretParam.MatchString(k) || slices.ContainsFunc(vs, isToken) {
			return "its URL query has a key or token"
		}
	}
	for _, seg := range strings.Split(r.url.Path, "/") {
		if isToken(seg) {
			return "its URL path has a token-like part"
		}
	}
	if slices.ContainsFunc(r.headers, headerLiteral) {
		return "a header value is not just [Scheme ]${VAR} (only Accept, Content-Type, User-Agent, Cache-Control and MCP-Protocol-Version may hold a short plain value)"
	}
	return ""
}

// mcpRemoteLiteral: an mcp-remote wrapper with a literal secret in its args;
// the sync keeps it on the host (hard requirement 3). Looser than
// parseMCPRemote: any launcher and options, every --header and URL.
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
			if (mcpRemote{url: u}).literalSecret(false) != "" {
				return true
			}
		}
	}
	return r.literalSecret(false) != ""
}

// mcpRemoteFix returns the commands that re-add an mcp-remote wrapper as an
// http (or sse) server with the same headers, and notes. Never a command
// that would print a literal secret; each header variable must come from
// the host environment: Claude expands headers from its own environment,
// not from the server's env.
func mcpRemoteFix(h *MCPHostOnly, raw json.RawMessage) {
	scope, name := h.Scope, h.Name
	r, ok := parseMCPRemote(raw)
	if !ok || r.url.Scheme != "https" || len(r.headers) == 0 || strings.Contains(r.rawURL, "${") {
		return // no headers: nothing to keep on the host, no route
	}
	token := func(hd string) bool {
		_, v, _ := strings.Cut(hd, ":")
		return headerRef.MatchString(strings.TrimSpace(v)) || headerLiteral(hd)
	}
	if len(r.env) == 0 && !slices.ContainsFunc(r.headers, token) {
		return // plain headers, no env: copied in and works as it is
	}
	if where := r.literalSecret(true); where != "" {
		h.Notes = []string{where + ", which may be a secret: no command printed; move the secret into an environment variable (${VAR} in a header), then run doctor again"}
		return
	}
	var notes []string
	headers := map[string]string{}
	for _, hd := range r.headers {
		k, v, _ := strings.Cut(hd, ":")
		k = strings.TrimSpace(k)
		if slices.ContainsFunc(slices.Collect(maps.Keys(headers)), func(o string) bool { return strings.EqualFold(o, k) }) {
			h.Notes = []string{"header " + k + " is given twice: no command printed; re-add it by hand as an http server"}
			return
		}
		headers[k] = strings.TrimSpace(v)
		m := headerRef.FindStringSubmatch(strings.TrimSpace(v))
		if m == nil {
			continue // a plain value such as Accept: application/json
		}
		v2 := m[1]
		if _, inServer := r.env[v2]; inServer {
			h.Notes = []string{"header variable " + v2 + " is set in the server's env: Claude takes header variables from its own environment, so export " + v2 + " in your shell instead, then run doctor again"}
			return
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
	// A new backup file per run (mktemp: unique, owner-only), named by the
	// command itself: a fixed name would keep an old backup (cp -n) or lose
	// the good one on a re-run, and the undo would bring back the wrong file
	// (projects, servers, login).
	notes = append(notes, "test it on the host with `claude mcp list`; to undo, run the `cp` line the first command printed")
	entry, err := json.Marshal(map[string]any{"type": transport, "url": r.rawURL, "headers": headers})
	if err != nil {
		return
	}
	h.Fix = []string{`b=$(mktemp ~/.claude.json.sandboxai-bak-XXXXXX) && cp ~/.claude.json "$b" && echo "undo: cp '$b' ~/.claude.json"`, cd + "claude mcp remove --scope " + claudeScope + " " + ShellQuote(name), add}
	h.Notes, h.Old, h.New, h.ClaudeScope, h.Dir = notes, raw, entry, claudeScope, scope
}

// SetClaudeMCPEntry replaces the MCP server name in the host's
// ~/.claude.json (scope as in MCPHostOnly) with entry, in one atomic write
// (owner-only), if it is still was. Only that entry changes: other keys and
// projects are kept as raw JSON. Claude sessions write this file too: if it
// changed between the read and the write, the edit is redone on the new
// content (a few tries), so their change is not lost. A linked
// ~/.claude.json is refused: the rename would replace the link. Host side
// only (doctor).
func SetClaudeMCPEntry(home, scope, name string, was, entry json.RawMessage) error {
	path := filepath.Join(home, ".claude.json")
	for try := 0; try < 5; try++ {
		fi, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file (a link?): change it with `claude mcp` instead", path)
		}
		before, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out, err := setMCPEntry(before, scope, name, was, entry)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		// Re-read right before the rename: a write in between means redo.
		if now, err := os.ReadFile(path); err != nil || !bytes.Equal(now, before) {
			continue
		}
		return writeAtomic(path, out)
	}
	return fmt.Errorf("%s keeps changing (a Claude session writing it?): close Claude and run it again", path)
}

// setMCPEntry is SetClaudeMCPEntry's edit of the file content: user scope
// in mcpServers, project scope in projects[scope].mcpServers.
func setMCPEntry(content []byte, scope, name string, was, entry json.RawMessage) ([]byte, error) {
	var cfg map[string]json.RawMessage
	if err := json.Unmarshal(content, &cfg); err != nil {
		return nil, err
	}
	// holder is the object with the mcpServers key: the file or one project.
	holder := cfg
	var projects map[string]json.RawMessage
	if scope != "" {
		if err := json.Unmarshal(cfg["projects"], &projects); err != nil {
			return nil, fmt.Errorf("projects: %w", err)
		}
		holder = nil // a fresh map: decoding into cfg would merge the project into it
		if err := json.Unmarshal(projects[scope], &holder); err != nil || holder == nil {
			return nil, fmt.Errorf("project %s: not an object", scope)
		}
	}
	var servers map[string]json.RawMessage
	if err := json.Unmarshal(holder["mcpServers"], &servers); err != nil {
		return nil, fmt.Errorf("mcpServers: %w", err)
	}
	if !sameJSON(servers[name], was) {
		return nil, fmt.Errorf("MCP server %q changed meanwhile: run doctor again", name)
	}
	servers[name] = entry
	var err error
	if holder["mcpServers"], err = json.Marshal(servers); err != nil {
		return nil, err
	}
	if scope != "" {
		if projects[scope], err = json.Marshal(holder); err != nil {
			return nil, err
		}
		if cfg["projects"], err = json.Marshal(projects); err != nil {
			return nil, err
		}
	}
	out, err := json.MarshalIndent(cfg, "", "  ")
	return append(out, '\n'), err
}
