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
	"strconv"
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

// mcpRemote is a stdio server that runs mcp-remote against a URL: the same
// server as an http one with those headers.
type mcpRemote struct {
	rawURL    string
	url       *url.URL
	headers   []string // "Name: value"
	transport string   // --transport value, "" if not given
	env       map[string]string
}

// cmdBase is a command's lower-case base name without .cmd/.exe.
func cmdBase(c string) string {
	c = strings.ToLower(filepath.Base(strings.ReplaceAll(c, `\`, "/")))
	for _, ext := range []string{".cmd", ".exe"} {
		c = strings.TrimSuffix(c, ext)
	}
	return c
}

// mcpRemoteArgs: mcp-remote's own args (URL first) when cmd runs it the
// known ways: npx/bunx/pnpx [-y] mcp-remote[@version], a global mcp-remote,
// either behind Windows' `cmd /c`.
func mcpRemoteArgs(cmd string, args []string) ([]string, bool) {
	if cmdBase(cmd) == "cmd" && len(args) > 1 && strings.EqualFold(args[0], "/c") {
		cmd, args = args[1], args[2:]
	}
	switch cmdBase(cmd) {
	case "npx", "bunx", "pnpx":
		for len(args) > 0 && (args[0] == "-y" || args[0] == "--yes") {
			args = args[1:]
		}
		if len(args) == 0 || (args[0] != "mcp-remote" && !strings.HasPrefix(args[0], "mcp-remote@")) {
			return nil, false
		}
		args = args[1:]
	case "mcp-remote":
	default:
		return nil, false
	}
	return args, len(args) > 0
}

// headerRef is a header value that holds no literal secret: an optional
// scheme word (only Bearer, Basic, Token: any other word could be a token)
// and one ${VAR}, no default (it could be a literal secret).
var headerRef = regexp.MustCompile(`^(?:(?i:bearer|basic|token) )?\$\{([A-Za-z_][A-Za-z0-9_]*)\}$`)

// headerName: a header name of a clean wrapper; each part between - is
// checked by keyLike as well (X-Key-a1b2c3…: ${T} is not clean).
var headerName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// tokenLike: a URL path segment that looks like a key (long, letters and
// digits mixed), as some servers take one in the path.
var tokenLike = regexp.MustCompile(`^[A-Za-z0-9_\-.~]{20,}$`)

// plainHeader: headers known to carry no secret. Fail closed (hard
// requirement 3): any other name counts as one, X-Tenant: abc123 too.
var plainHeader = regexp.MustCompile(`(?i)^(accept|content-type|user-agent|cache-control|mcp-protocol-version)$`)

// plainValue: what such a header plainly holds (application/json,
// 2025-06-18, no-cache, max-age=0): lower case, short, no ${ (a default
// could be a secret). Mixed case (base64, Mozilla/5.0) counts as a secret.
var plainValue = regexp.MustCompile(`^[a-z0-9.*/+;=, -]{0,64}$`)

// headerLiteral: a "Name: value" header that may hold a literal secret:
// a name that is not a plain headerName, or a value that is anything but
// [Scheme ]${VAR} or a plainHeader with a plainValue whose words (at space
// , ;) over 10 characters have no digit (2025-06-18 has 10). No colon
// counts: it cannot be read.
func headerLiteral(h string) bool {
	k, v, ok := strings.Cut(h, ":")
	if !ok {
		return true
	}
	k = strings.TrimSpace(k)
	if !headerName.MatchString(k) || slices.ContainsFunc(strings.Split(k, "-"), keyLike) {
		return true
	}
	v = strings.TrimSpace(v)
	if headerRef.MatchString(v) {
		return false
	}
	mixed := func(w string) bool { return len(w) > 10 && strings.ContainsAny(w, "0123456789") }
	return !plainHeader.MatchString(k) || !plainValue.MatchString(v) ||
		slices.ContainsFunc(strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(" ,;", r) }), mixed)
}

// isToken: long, letters and digits mixed (an API key, not a word).
func isToken(s string) bool {
	return tokenLike.MatchString(s) && strings.ContainsAny(s, "0123456789") &&
		strings.ContainsAny(strings.ToLower(s), "abcdefghijklmnopqrstuvwxyz")
}

// keyLike: isToken, or over 12 characters with a digit or a capital after
// the first character (AbCdEfGhIjKlMnOp, a UUID), which a word rarely has.
// A long lower-case word passes: it cannot be told from a key (G16).
func keyLike(s string) bool {
	if isToken(s) {
		return true
	}
	if len(s) <= 12 {
		return false
	}
	return strings.ContainsAny(s, "0123456789") || strings.ContainsAny(s[1:], "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
}

// plainPart: a URL path part or host label of a clean wrapper.
var plainPart = regexp.MustCompile(`^[A-Za-z0-9._~-]*$`)

// mcpRemoteSafeFlag: mcp-remote options known to carry no secret.
var mcpRemoteSafeFlag = []string{"--debug", "--allow-http", "--silent"}

// mcpRemoteTransport: the values mcp-remote's --transport takes.
var mcpRemoteTransport = []string{"http-only", "sse-only", "http-first", "sse-first"}

// checkMCPRemote is the one rule for mcp-remote wrappers, shared by the sync
// (mcpRemoteLiteral) and doctor (mcpRemoteFix), so they cannot disagree.
// isRemote: the command line runs mcp-remote (mcpRemoteWord). dirty: why it is
// not a known clean form; r is set only when it is clean. An allow list, not
// secret patterns (hard requirement 3): the known launch (mcpRemoteArgs), an
// http(s) URL without user, query or fragment whose host labels and path
// parts are plain and not token-like (base64 with + = %, a token as a
// subdomain), then only headers without headerLiteral, a known --transport,
// mcpRemoteSafeFlag and a callback port. Anything else (node …/proxy.js,
// --static-oauth-client-info, ?client=x) may hold a secret. The reasons
// never quote a value: doctor prints them.
func checkMCPRemote(raw json.RawMessage) (r mcpRemote, isRemote bool, dirty []string) {
	var s struct {
		Command string            `json:"command"`
		Args    []string          `json:"args"`
		Env     map[string]string `json:"env"`
	}
	if json.Unmarshal(raw, &s) != nil || !slices.ContainsFunc(append([]string{s.Command}, s.Args...), mcpRemoteWord) {
		return mcpRemote{}, false, nil
	}
	args, ok := mcpRemoteArgs(s.Command, s.Args)
	if !ok {
		return mcpRemote{}, true, []string{"it does not start mcp-remote a known way (npx, bunx or pnpx [-y] mcp-remote, or mcp-remote, URL first)"}
	}
	r = mcpRemote{rawURL: args[0], env: s.Env}
	u, err := url.Parse(args[0])
	r.url = u
	// Host labels: isToken only (ec2-54-12-34-56 is a plain host name).
	oddPath := func(p string) bool { return !plainPart.MatchString(p) || keyLike(p) }
	oddHost := func(p string) bool { return !plainPart.MatchString(p) || isToken(p) }
	switch {
	case err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http"):
		dirty = append(dirty, "its first argument is not an http(s) URL")
	case u.User != nil:
		dirty = append(dirty, "its URL has a user")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		dirty = append(dirty, "its URL has a query or fragment")
	case u.RawPath != "" || slices.ContainsFunc(strings.Split(u.Path, "/"), oddPath) || slices.ContainsFunc(strings.Split(u.Hostname(), "."), oddHost):
		dirty = append(dirty, "its URL has an encoded, unusual or token-like part")
	}
	other := false
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--header" && i+1 < len(args):
			i++
			r.headers = append(r.headers, args[i])
		case strings.HasPrefix(a, "--header="):
			r.headers = append(r.headers, strings.TrimPrefix(a, "--header="))
		case a == "--transport" && i+1 < len(args) && slices.Contains(mcpRemoteTransport, args[i+1]):
			i++
			r.transport = args[i]
		case slices.Contains(mcpRemoteSafeFlag, a), isPort(a):
		default:
			other = true
		}
	}
	if other {
		dirty = append(dirty, "it has an argument that is not a known safe option (--header, --transport, --debug, --allow-http, --silent, a callback port)")
	}
	if slices.ContainsFunc(r.headers, headerLiteral) {
		dirty = append(dirty, "a header value is not just [Scheme ]${VAR} (only Accept, Content-Type, User-Agent, Cache-Control and MCP-Protocol-Version may hold a short plain value)")
	}
	if len(dirty) > 0 {
		return mcpRemote{}, true, dirty
	}
	return r, true, nil
}

// mcpRemoteWord: a command or arg that runs mcp-remote: the package or
// program itself (mcp-remote, mcp-remote@1, …/bin/mcp-remote.cmd) or a file
// in its folder (…/node_modules/mcp-remote/dist/proxy.js). Not a URL, not a
// name that only contains it (my-mcp-remote-tools): such a server is not a
// wrapper and falls under the general rule (env, headers).
func mcpRemoteWord(a string) bool {
	if strings.Contains(a, "://") {
		return false
	}
	b := cmdBase(a)
	return b == "mcp-remote" || strings.HasPrefix(b, "mcp-remote@") ||
		strings.Contains(strings.ToLower(strings.ReplaceAll(a, `\`, "/")), "/mcp-remote/")
}

// mcpRemoteLiteral: an mcp-remote wrapper that is not a known clean form
// (checkMCPRemote); the sync keeps it on the host.
func mcpRemoteLiteral(raw json.RawMessage) bool {
	_, _, dirty := checkMCPRemote(raw)
	return len(dirty) > 0
}

// isPort: a TCP port number (mcp-remote's optional OAuth callback port).
func isPort(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n > 0 && n < 65536 && strconv.Itoa(n) == s
}

// mcpRemoteFix returns the commands that re-add an mcp-remote wrapper as an
// http (or sse) server with the same headers, and notes. Never a command
// that would print a literal secret; each header variable must come from
// the host environment: Claude expands headers from its own environment,
// not from the server's env.
func mcpRemoteFix(h *MCPHostOnly, raw json.RawMessage) {
	scope, name := h.Scope, h.Name
	r, isRemote, dirty := checkMCPRemote(raw)
	if !isRemote {
		return
	}
	if len(dirty) > 0 {
		h.Notes = []string{strings.Join(dirty, "; ") + ": it may hold a secret, so it stays on the host and no command is printed; move a secret into an environment variable (${VAR} in a header), or re-add the server by hand as an http server (`claude mcp add --transport http`), then run doctor again"}
		return
	}
	ref := func(hd string) bool {
		_, v, _ := strings.Cut(hd, ":")
		return headerRef.MatchString(strings.TrimSpace(v))
	}
	if len(r.headers) == 0 || (len(r.env) == 0 && !slices.ContainsFunc(r.headers, ref)) {
		return // no headers: nothing to route; plain headers, no env: copied in and works as it is
	}
	if r.url.Scheme != "https" {
		h.Notes = []string{"its URL is http, not https: sandboxai routes only https servers; switch it to https if the server offers it, then run doctor again"}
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
	// --transport http-only/sse-only names it; otherwise mcp-remote falls
	// back between the two, so guess and say so.
	transport := map[string]string{"http-only": "http", "sse-only": "sse"}[r.transport]
	if transport == "" {
		transport = "http"
		if r.transport == "sse-first" || (r.transport == "" && strings.HasSuffix(strings.TrimSuffix(r.url.Path, "/"), "/sse")) {
			transport = "sse"
		}
		notes = append(notes, "mcp-remote falls back between transports; if `claude mcp list` cannot connect afterwards, try --transport sse (or http)")
	}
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
