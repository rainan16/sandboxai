// Package policy defines the sandbox policy shared by every backend.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/rainan16/sandboxai/internal/platform"
)

// Policy is the single, backend-independent description of what a sandboxed
// agent may do. Every backend must enforce it or refuse to start (fail closed).
type Policy struct {
	// Workdir is mounted read-write. Defaults to the current directory.
	Workdir string `json:"workdir"`
	// ReadOnly paths the agent may read (toolchains, system dirs).
	ReadOnly []string `json:"read_only"`
	// ReadWrite extra paths the agent may write.
	ReadWrite []string `json:"read_write"`
	// HideRead regions are unreadable except for the granted paths above and
	// Workdir (gap G1). Default: the home directory, so dotfiles with plaintext
	// secrets (shell rc, tool configs) stay hidden without listing each one.
	HideRead []string `json:"hide_read"`
	// Deny hides credentials (e.g. ~/.ssh, **/.env), also inside granted
	// folders; only a grant of the path itself or of something inside it
	// opens it for reading, named in red at the start (grants.go). Writes
	// stay denied.
	Deny []string `json:"deny"`
	// DenyWrite paths stay readable but are never writable, even inside
	// granted paths (e.g. the agent's own settings and hooks).
	DenyWrite []string `json:"deny_write"`
	// Network controls egress. All allowed traffic goes through the
	// SandboxAI proxy, which can inject credentials so the agent never sees them.
	Network Network `json:"network"`
	// Env lists environment variables passed through; everything else is stripped.
	Env []string `json:"env"`
	// SetEnv are fixed, non-secret variables set inside the sandbox.
	SetEnv map[string]string `json:"set_env"`
	// Strict: the agent gets web content only from allowed hosts. The proxy
	// then refuses model API requests that use the provider's server-side web
	// tools (web search, web fetch, MCP connector): they run on the
	// provider's servers, so their traffic never passes the host allow list.
	// Off by default.
	Strict bool `json:"strict"`
	// AllowWebSearch re-enables server-side web search in strict mode. Web
	// fetch and the MCP connector stay blocked: they reach any URL.
	AllowWebSearch bool `json:"allow_web_search"`
	// AllowLocalPorts lets the agent listen on local ports (dev servers) and
	// connect to any port on localhost. Off by default: localhost reaches
	// every service on the host (databases, Docker, other dev servers), and
	// on macOS a listener may bind all interfaces, i.e. the local network.
	// Strict mode turns it off (LocalPorts).
	AllowLocalPorts bool `json:"allow_local_ports"`
	// AgentLinks: link -> agent binary, recorded by the agent preset and
	// created by MakeAgentLinks before a real run. Never from a policy file.
	AgentLinks map[string]string `json:"-"`
	// shimTools: PATH binary -> the tool its version manager names, so a preset
	// asks the host manager once per run (lookAgent).
	shimTools map[string]shimAnswer
	// AgentFiles: missing settings files the preset needs as regular files,
	// recorded by the preset and created by MakeAgentFiles before a real run
	// (F55). Never from a policy file.
	AgentFiles []string `json:"-"`
}

// Network is the egress part of a Policy. Nothing is reachable unless
// listed here; with both lists empty the sandbox has no network.
type Network struct {
	AllowDomains []string `json:"allow_domains"` // "github.com", "*.npmjs.org"
	Routes       []Route  `json:"routes"`
	// GitRepos may be pushed to and fetched with the host's git credential
	// (HOST/OWNER/REPO, gap F46); AddGitRoutes turns them into routes.
	GitRepos []string `json:"git_repos"`
}

// Route forwards http://<Name>.sandboxai.internal/... to Upstream and adds
// the real credential on the host side. The sandbox only sees BaseURLEnv
// pointing at the route host and a placeholder in SecretFrom.
type Route struct {
	Name     string `json:"name"`
	Upstream string `json:"upstream"` // https://api.anthropic.com
	Header   string `json:"header"`   // x-api-key | Authorization
	Prefix   string `json:"prefix"`   // "" | "Bearer "
	// SecretFrom: the env var that holds the placeholder in the sandbox; for
	// Source "" and "opencode-auth" also the host env var holding the key.
	// The claude-* sources read the host elsewhere (session.HostSecret checks
	// Source first): their SecretFrom only names the variable inside.
	SecretFrom string `json:"secret_from"`
	// Source says where the host reads the credential: "" = host env var
	// SecretFrom, "claude-oauth" = Claude Code subscription login,
	// "claude-setup-token" = host CLAUDE_CODE_OAUTH_TOKEN (`claude setup-token`),
	// "claude-saved-token" = that kind of token saved by `sandboxai login claude`,
	// "git-credential" = `git credential fill` for GitHost (AddGitRoutes),
	// "opencode-auth" = SecretFrom, else the API key OpenCode stored for
	// integration Name (`opencode auth login`), "claude-mcp" = the headers of MCP server MCPServer in scope MCPScope of
	// the host's ~/.claude.json (gap G16).
	Source    string `json:"source"`
	MCPScope  string `json:"mcp_scope,omitempty"`
	MCPServer string `json:"mcp_server,omitempty"`
	// Helper: the OpenCode binary for "opencode-auth", set by the preset only.
	// Never from a policy file: the host runs it.
	Helper string `json:"-"`
	// Optional (presets only): a credential that cannot be read at start
	// drops the route with a warning instead of stopping the run. ReadyEnv
	// is then set to "1" inside when the route is up.
	Optional bool   `json:"-"`
	ReadyEnv string `json:"-"`
	// GitHost and GitRepos (OWNER/REPO paths, lower case): a git route
	// (Source "git-credential", AddGitRoutes); never from a policy file.
	GitHost  string   `json:"-"`
	GitRepos []string `json:"-"`
	// AddHeader/AddValue: the proxy makes sure this value is in the
	// (comma-separated) request header, e.g. anthropic-beta for OAuth.
	AddHeader  string `json:"add_header"`
	AddValue   string `json:"add_value"`
	BaseURLEnv string `json:"base_url_env"` // env var the client reads, e.g. ANTHROPIC_BASE_URL
	BasePath   string `json:"base_path"`    // appended to the route URL, e.g. "/v1"
}

// RouteDomain is the fake domain for routes: http://<Name>.sandboxai.internal.
// Requests reach our proxy through srt's proxy (ours is its parentProxy). It
// never resolves; only our proxy answers for it.
const RouteDomain = ".sandboxai.internal"

// RouteHost returns the fake host name of a route. Route names are lower
// case (Load lower-cases a policy file's), as RouteName returns them.
func RouteHost(name string) string { return name + RouteDomain }

// RouteName is the reverse of RouteHost: the route name in host (any case,
// one trailing dot allowed), and whether host is a route host at all. An
// empty name is no route.
func RouteName(host string) (string, bool) {
	name, ok := strings.CutSuffix(strings.TrimSuffix(strings.ToLower(host), "."), RouteDomain)
	return name, ok && name != ""
}

// routeLabelRE is one dot-separated label of a route name.
var routeLabelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?$`)

// validRouteName reports whether RouteHost(name) is a valid host name and
// name is lower case (RouteName lower-cases the request host): labels of
// letters, digits, '-' and '_' (letter or digit at both ends, at most 63),
// at most 253 characters in all. Checked for policy-file routes; git route
// names (one label per host, GitRouteName) are not.
func validRouteName(name string) bool {
	if len(RouteHost(name)) > 253 {
		return false
	}
	for _, l := range strings.Split(name, ".") {
		if !routeLabelRE.MatchString(l) {
			return false
		}
	}
	return true
}

// Placeholder stands in for every real key inside the sandbox; our proxy
// adds the real one on the route.
const Placeholder = "sandboxai-injected-by-proxy"

// Presets cover the common model APIs so `--secret anthropic` just works.
var Presets = map[string]Route{
	"anthropic": {Name: "anthropic", Upstream: "https://api.anthropic.com", Header: "x-api-key", SecretFrom: "ANTHROPIC_API_KEY", BaseURLEnv: "ANTHROPIC_BASE_URL"},
	"openai":    {Name: "openai", Upstream: "https://api.openai.com", Header: "Authorization", Prefix: "Bearer ", SecretFrom: "OPENAI_API_KEY", BaseURLEnv: "OPENAI_BASE_URL", BasePath: "/v1"},
}

// AddRoute adds a route preset by name. Custom routes go in the policy file.
func (p *Policy) AddRoute(spec string) error {
	if r, ok := Presets[spec]; ok {
		p.SetRoute(r)
		return nil
	}
	return fmt.Errorf("unknown secret route %q (known: anthropic, openai; custom routes go in the policy file)", spec)
}

// SetRoute adds r, replacing an existing route with the same name, so
// `--secret anthropic` plus the claude preset yields one route (the preset's).
func (p *Policy) SetRoute(r Route) {
	for i, old := range p.Network.Routes {
		if old.Name == r.Name {
			p.Network.Routes[i] = r
			return
		}
	}
	p.Network.Routes = append(p.Network.Routes, r)
}

// route returns the route named name, if any.
func (p *Policy) route(name string) (Route, bool) {
	for _, r := range p.Network.Routes {
		if r.Name == name {
			return r, true
		}
	}
	return Route{}, false
}

// NeedsProxy reports whether any network access is granted.
func (p Policy) NeedsProxy() bool {
	return len(p.Network.AllowDomains) > 0 || len(p.Network.Routes) > 0
}

// WSLHidden: on WSL2, the Windows drives (wherever wsl.conf mounts them),
// /mnt (also /mnt/wsl, shared with other distros) and the WSL interop
// sockets, through which a Windows .exe started inside would run on the
// host, outside the sandbox (gap P2). A workdir or grant on a drive is
// re-opened like one under home.
func WSLHidden(h platform.Info) []string {
	hide := []string{"/mnt", "/run/WSL"}
	for _, d := range h.WinDrives {
		if !Within(d, "/mnt") {
			hide = append(hide, d)
		}
	}
	return hide
}

// detect is the host probe; a variable so tests can fake WSL.
var detect = platform.Detect

// accountHome is the home of the account running sandboxai, from the OS user
// database, not $HOME; a variable so tests can fake it.
var accountHome = func() string {
	u, err := user.Current()
	if err != nil {
		return ""
	}
	return u.HomeDir
}

// AccountHome returns the account's own home when $HOME points elsewhere,
// else "". It is hidden like $HOME and its credentials denied, so a scratch
// or wrong HOME (a test, a launcher) never opens the real ~/.ssh. An account
// home of / (system users) or one that does not exist holds nothing to hide.
//
// Linux builds without cgo read only /etc/passwd: for an LDAP/sssd account
// Go falls back to $HOME, so this returns "" there (gaps G23).
func AccountHome() string {
	acct := accountHome()
	if !filepath.IsAbs(acct) {
		return ""
	}
	acct = filepath.Clean(acct)
	if acct == filepath.Dir(acct) {
		return ""
	}
	fi, err := os.Stat(acct)
	if err != nil || !fi.IsDir() {
		return ""
	}
	// The same folder on disk is one home: symlinked (/home -> /var/home) or
	// spelled in another case (macOS, Windows).
	if home, _ := os.UserHomeDir(); home != "" {
		if hi, err := os.Stat(home); err == nil && os.SameFile(fi, hi) {
			return ""
		}
	}
	return acct
}

// homes returns $HOME and, when it differs, the account's own home.
func homes() []string {
	var out []string
	if home, _ := os.UserHomeDir(); home != "" {
		out = append(out, home)
	}
	if acct := AccountHome(); acct != "" {
		out = append(out, acct)
	}
	return out
}

// Default returns a deny-by-default policy rooted at workdir.
func Default(workdir string) Policy {
	hs := homes()
	hide := slices.Clone(hs)
	if h := detect(); h.WSL == 2 {
		hide = append(hide, WSLHidden(h)...)
	}
	return Policy{
		Workdir:   workdir,
		HideRead:  hide,
		Deny:      defaultDeny(hs...),
		DenyWrite: append(ProjectAgentConfig(workdir), GitDenyWrite(workdir)...),
		Env:       []string{"PATH", "HOME", "LANG", "TERM", "USER", "LOGNAME", "SHELL", "TMPDIR"},
	}
}

// ProjectAgentConfig: files in the workdir that an agent runs on the HOST,
// outside the sandbox, the next time the user starts it in this project
// (hooks, plugins, status line, MCP servers, permission allow lists). If the sandboxed
// agent could write them, it could plant code that escapes later. srt already
// protects .git/hooks, .git/config, .mcp.json, .vscode, .idea,
// .claude/commands and .claude/agents; we add the rest and repeat the Claude
// ones so we do not depend on srt's list staying the same.
func ProjectAgentConfig(workdir string) []string {
	var out []string
	for _, p := range []string{
		".claude/settings.json", ".claude/settings.local.json",
		".claude/hooks", ".claude/skills", ".claude/commands", ".claude/agents",
		".mcp.json",
		// OpenCode: config, plugins, tools, agents, commands.
		"opencode.json", "opencode.jsonc", ".opencode",
	} {
		out = append(out, filepath.Join(workdir, filepath.FromSlash(p)))
	}
	// OpenCode also loads them from every folder between its start folder and
	// the repo root, so a host start in a subfolder runs nested ones. Only
	// below the workdir, and only on macOS: on Linux srt 0.0.83 left even
	// existing nested ones writable and would still walk the tree (gaps F36).
	if detect().OS == "darwin" {
		for _, p := range []string{"opencode.json", "opencode.jsonc", ".opencode"} {
			out = append(out, filepath.Join(workdir, "**", p))
		}
	}
	return out
}

// defaultDeny is the built-in credential deny list (gap W3), for each home.
func defaultDeny(homes ...string) []string {
	// Env files by common names (F64); a grant of the exact file still opens
	// one (F63). Generic names (env, secrets.json) stay visible.
	deny := []string{"**/.env", "**/.env.*", "**/.envrc", "**/*.env", "**/.env-*", "**/.env_*", "**/.envs", "**/.secrets"}
	for _, home := range homes {
		deny = append(deny, homeDeny(home)...)
	}
	return deny
}

// homeDeny: credentials, histories and browser data in one home.
func homeDeny(home string) []string {
	var deny []string
	for _, p := range []string{
		".ssh", ".gnupg", ".aws", ".kube", ".azure", ".config/gcloud", ".config/gh",
		".docker/config.json", ".npmrc", ".netrc", ".git-credentials", ".pypirc",
		".config/sandboxai", // agent must not edit its own policy
		".bash_history", ".zsh_history", ".zsh_sessions", ".python_history", ".node_repl_history",
		// macOS: keychains, cookies, browser profiles
		"Library/Keychains", "Library/Cookies",
		"Library/Application Support/Google/Chrome",
		"Library/Application Support/Firefox",
		"Library/Application Support/BraveSoftware",
		"Library/Application Support/Microsoft Edge",
		"Library/Safari",
	} {
		deny = append(deny, filepath.Join(home, filepath.FromSlash(p)))
	}
	return deny
}

// Load reads a JSON policy and fills unset fields from Default.
func Load(path, workdir string) (Policy, error) {
	p := Default(workdir)
	if path == "" {
		return p, p.Validate()
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return p, fmt.Errorf("read policy: %w", err)
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return p, fmt.Errorf("parse policy %s: %w", path, err)
	}
	// Host names match in any case: lower-case them once here, so every
	// later comparison (routes, allow list) is a plain one.
	p.Network.AllowDomains = LowerDomains(p.Network.AllowDomains)
	for i := range p.Network.Routes {
		p.Network.Routes[i].Name = strings.ToLower(p.Network.Routes[i].Name)
	}
	if p.Workdir == "" {
		p.Workdir = workdir
	}
	// A policy file adds to the built-in deny lists and the hidden home; it
	// can never drop them (a "deny": [] would otherwise expose ~/.ssh,
	// keychains, .env files; a "hide_read": [] every dotfile, gap G10).
	def := Default(p.Workdir)
	p.HideRead = union(p.HideRead, def.HideRead)
	p.Deny = union(p.Deny, def.Deny)
	p.DenyWrite = union(p.DenyWrite, def.DenyWrite)
	return p, p.Validate()
}

// LowerDomains lower-cases host names (they match in any case) and drops
// the duplicates that leaves.
func LowerDomains(ds []string) []string {
	var out []string
	for _, d := range ds {
		if d = strings.ToLower(d); !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out
}

// union returns a followed by the entries of b not already in it.
func union(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(append([]string{}, a...), b...) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// Validate reports a policy the sandbox could not enforce as intended: a
// workdir or granted path too broad to keep the home hidden (gap G1), a host
// pattern broader than one domain, or a pass-through variable that looks
// like a secret (hard requirement 3). Flags, the saved config and policy
// files all go through the same checks.
func (p Policy) Validate() error {
	if p.Workdir == "" {
		return errors.New("workdir is required")
	}
	if err := ValidatePath(p.Workdir); err != nil {
		if hasWildcard(p.Workdir) {
			return fmt.Errorf("workdir %s has a wildcard (* ? [ ]), which srt would read as a pattern; start sandboxai from a folder whose path has none", p.Workdir)
		}
		return fmt.Errorf("workdir %s is writable inside, and it is the whole disk or contains your home directory (on WSL: a Windows drive or user profile); start sandboxai from a project folder", p.Workdir)
	}
	for _, path := range append(slices.Clone(p.ReadOnly), p.ReadWrite...) {
		if err := ValidatePath(path); err != nil {
			return err
		}
	}
	for _, d := range p.Network.AllowDomains {
		if err := ValidateDomain(d); err != nil {
			return err
		}
	}
	for _, r := range p.Network.GitRepos {
		if err := ValidateGitRepo(r); err != nil {
			return err
		}
	}
	// Git routes come from git_repos only (AddGitRoutes, after Validate): a
	// hand-made one could send the host's git login to another upstream.
	seen := map[string]bool{}
	for _, r := range p.Network.Routes {
		if !validRouteName(r.Name) {
			return fmt.Errorf("route name %q: use lower-case letters, digits, '-' and '_' in dot-separated parts that start and end with a letter or digit (at most 63 characters each)", r.Name)
		}
		if seen[r.Name] {
			return fmt.Errorf("route name %q: used twice", r.Name)
		}
		seen[r.Name] = true
		if r.Source == "git-credential" {
			return fmt.Errorf("route %s: source git-credential is set by git_repos / `sandboxai allow git`, not by a route", r.Name)
		}
	}
	// set_env holds fixed values from a policy file; a secret there would
	// reach the agent just like a passed-through one.
	for _, e := range append(slices.Clone(p.Env), slices.Sorted(maps.Keys(p.SetEnv))...) {
		if err := ValidateEnv(e); err != nil {
			return err
		}
	}
	return nil
}

// LocalPorts reports whether the agent may use local ports: allowed and not
// in strict mode, which keeps the agent off the host's localhost services.
func (p Policy) LocalPorts() bool {
	return LocalPortsOn(p.AllowLocalPorts, p.Strict)
}

// LocalPortsOn is the one rule for allowed local ports and strict mode, for
// callers that hold a Config instead of a Policy (doctor, the sandbox note).
func LocalPortsOn(allow, strict bool) bool {
	return allow && !strict
}
