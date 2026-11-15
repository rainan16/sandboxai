package policy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Agent is a preset for `sandboxai run NAME`.
type Agent struct {
	// Setup adds what the agent needs to work (config dirs, API route, login)
	// and nothing more. It may adjust argv.
	Setup func(p *Policy, home string, argv []string) []string
	// Instruct hands the agent SandboxNote in its own way (system prompt,
	// config). nil for agents without a model, e.g. shells.
	Instruct func(argv []string, note string) []string
}

// Agents are the known presets, by command name.
var Agents = map[string]Agent{
	"claude": {Setup: claudeAgent, Instruct: appendClaudePrompt},
	"bash":   {Setup: shellAgent},
	"zsh":    {Setup: shellAgent},
}

// ApplyAgent adds the preset named by argv[0]'s base name and returns the
// (possibly adjusted) argv. It reports whether the name is a known agent.
// Call it after all allow entries are added: the note lists them.
func (p *Policy) ApplyAgent(argv []string) ([]string, bool) {
	a, ok := Agents[filepath.Base(argv[0])]
	if !ok {
		return argv, false
	}
	home, _ := os.UserHomeDir()
	// Folders the user granted, before the preset adds its own (config dirs).
	grants := Grants{Workdir: p.Workdir, Read: slices.Clone(p.ReadOnly), Write: slices.Clone(p.ReadWrite),
		Strict: p.Strict, WebSearch: p.AllowWebSearch, AllowLocalPorts: p.AllowLocalPorts}
	argv = a.Setup(p, home, argv)
	if a.Instruct != nil {
		grants.Hosts = p.Network.AllowDomains
		argv = a.Instruct(argv, SandboxNote(grants))
	}
	return argv, true
}

// Grants is what SandboxNote lists: the user's allow list, without the
// preset's own config dirs.
type Grants struct {
	Hosts       []string
	Workdir     string
	Read, Write []string
	// Strict mode, and whether web search stays allowed in it.
	Strict, WebSearch bool
	// AllowLocalPorts: the user allowed local ports (dev servers); strict
	// mode still turns them off (LocalPortsOn).
	AllowLocalPorts bool
}

// SandboxNote tells an agent that blocked hosts and folders are policy, not
// outages or bugs, so it reports them instead of retrying or looking for a
// way around. Agent neutral: the errors themselves cannot carry this (Node
// fetch drops the proxy's 403 and reason, no TLS interception, ADR 0007; a
// denied file is a bare EPERM).
func SandboxNote(g Grants) string {
	list := func(l []string) string {
		if len(l) == 0 {
			return "none"
		}
		return strings.Join(l, ", ")
	}
	strict := ""
	if g.Strict {
		blocked := "web search, web fetch"
		if g.WebSearch {
			blocked = "web fetch"
		}
		strict = "Strict mode is on: your model API's own " + blocked + " and MCP connector tools are blocked too (HTTP 403 \"blocked by sandbox policy\"); " +
			"web content comes only from the allowed hosts. "
		if !g.WebSearch {
			strict += "The user can allow web search with `sandboxai allow web-search`. "
		}
	}
	ports := "Listening on local ports (dev servers, `go run`, `npm run dev`) fails with \"bind: operation not permitted\" (EPERM), " +
		"and connecting to services on localhost fails too (only your HTTP(S)_PROXY on localhost works), on purpose. " +
		"The user can allow it with `sandboxai allow local-ports` " +
		"(or `sandboxai run --allow-local-ports` for one run) and then restart the session. "
	if g.Strict {
		allow := ", allow local ports,"
		if g.AllowLocalPorts {
			allow = "" // already allowed: only strict mode is in the way
		}
		ports = "Listening on local ports (dev servers) fails with \"bind: operation not permitted\" (EPERM), " +
			"and connecting to services on localhost fails too (only your HTTP(S)_PROXY on localhost works), on purpose: strict mode blocks them. " +
			"The user can turn strict mode off with `sandboxai strict off` (or run without `--strict`)" + allow + " and restart the session. "
	}
	if LocalPortsOn(g.AllowLocalPorts, g.Strict) {
		ports = "You may listen on local ports (dev servers) and connect to localhost; the user can open them from the host. "
	}
	return "You are running inside sandboxai, a sandbox the user set up. Network and file access are limited to allow lists. " +
		"Allowed hosts: " + list(g.Hosts) + " (plus your model API). " +
		"Requests to any other host are blocked on purpose by this policy; it is not an outage or a bug. " + strict +
		"A block can show up as HTTP 403 (\"blocked by sandbox policy\", \"host is not on the allow list\", X-Proxy-Error header), " +
		"\"CONNECT tunnel failed, response 403\", or a generic fetch/DNS error such as \"fetch failed\" or ENOTFOUND for that host. " +
		"Writable folders: " + list(append([]string{g.Workdir}, g.Write...)) + ". " +
		"Extra read-only folders: " + list(g.Read) + ". " +
		"The home directory is hidden apart from these; system folders are readable but not writable. " +
		"Reading or writing anywhere else fails with \"Operation not permitted\" (EPERM) on purpose; it is not a permissions bug to fix. " +
		ports +
		"When a host or folder is blocked, do not retry it or try other tools, URLs or paths to get around the block. " +
		"Tell the user what was blocked and that they can allow it on the host with `sandboxai allow net HOST`, " +
		"`sandboxai allow read PATH` or `sandboxai allow write PATH` " +
		"(or `sandboxai run --allow-net HOST` / `--allow-read PATH` / `--allow-write PATH` for one run) and then restart the session."
}

// ShellDir is the sandbox shells' own dotfile dir: rc files and history.
// The real ~/.zshrc and ~/.bashrc stay hidden (they often hold `export KEY=`).
func ShellDir(home string) string {
	return filepath.Join(home, ".local", "state", "sandboxai", "shell")
}

// shellAgent: interactive bash or zsh. Startup files and history come from
// ShellDir instead of the hidden home. History is writable; rc files are
// read-only inside (edit them on the host), so the agent cannot plant code
// that runs in a later session.
func shellAgent(p *Policy, home string, argv []string) []string {
	dir := ShellDir(home)
	_ = os.MkdirAll(dir, 0o700)
	p.ReadWrite = append(p.ReadWrite, dir)
	for _, f := range []string{".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout", ".bashrc", ".bash_profile", ".profile"} {
		p.DenyWrite = append(p.DenyWrite, filepath.Join(dir, f))
	}
	if p.SetEnv == nil {
		p.SetEnv = map[string]string{}
	}
	// zsh reads its startup files from ZDOTDIR; macOS /etc/zshrc puts
	// HISTFILE and zsh_sessions there too.
	p.SetEnv["ZDOTDIR"] = dir
	if filepath.Base(argv[0]) != "bash" {
		return argv
	}
	// bash has no variable for ~/.bashrc; --rcfile is ignored when not interactive.
	p.SetEnv["HISTFILE"] = filepath.Join(dir, ".bash_history")
	p.SetEnv["BASH_SILENCE_DEPRECATION_WARNING"] = "1" // macOS "default shell is now zsh" notice
	return append([]string{argv[0], "--rcfile", filepath.Join(dir, ".bashrc")}, argv[1:]...)
}

// ClaudeTestedVersion is the oldest Claude Code the preset was verified with
// (escape tests + interactive run). Older versions may lack CLAUDE_CODE_TMPDIR
// or CLAUDE_CONFIG_DIR handling; `sandboxai doctor` warns, it does not block.
const ClaudeTestedVersion = "2.1.311"

// claudeAgent: Claude Code.
//   - API: all calls go to the anthropic route. With ANTHROPIC_API_KEY on the
//     host the key is injected; otherwise the subscription (OAuth) token from
//     the host login is injected. Neither is visible inside.
//   - Files: ~/.claude is writable (sessions, history), but the agent cannot
//     change its own settings, hooks, skills or plugins, and cannot read the
//     stored login. The host's ~/.claude.json stays hidden; see syncClaudeConfig.
func claudeAgent(p *Policy, home string, argv []string) []string {
	r := Presets["anthropic"]
	if os.Getenv("ANTHROPIC_API_KEY") == "" {
		r.Source = "claude-oauth"
		r.Header, r.Prefix = "Authorization", "Bearer "
		r.SecretFrom = "ANTHROPIC_AUTH_TOKEN"
		r.AddHeader, r.AddValue = "anthropic-beta", "oauth-2025-04-20"
	}
	p.SetRoute(r)

	dir := filepath.Join(home, ".claude")
	for _, r := range syncClaudeConfig(home) {
		p.SetRoute(r)
	}
	p.ReadWrite = append(p.ReadWrite, dir)
	p.Deny = append(p.Deny, filepath.Join(dir, ".credentials.json"))
	// .config.json: legacy global config; the host reads it instead of
	// ~/.claude.json when present, so it is as dangerous as that file.
	for _, f := range []string{"settings.json", "settings.local.json", "hooks", "skills", "plugins", "commands", "agents", "CLAUDE.md", "keybindings.json", "statusline-command.sh", ".config.json"} {
		p.DenyWrite = append(p.DenyWrite, filepath.Join(dir, f))
	}
	if p.SetEnv == nil {
		p.SetEnv = map[string]string{}
	}
	// Telemetry, update checks and error reports go to other hosts; keep them off.
	p.SetEnv["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
	p.SetEnv["DISABLE_AUTOUPDATER"] = "1"
	// Global config goes to CLAUDE_CONFIG_DIR/.claude.json; settings stay at
	// CLAUDE_CONFIG_DIR/settings.json, the same file as without it.
	p.SetEnv["CLAUDE_CONFIG_DIR"] = dir
	// With nonessential traffic off the fullscreen rollout gate reads as off, so
	// the TUI falls back to the classic renderer. Let the host's explicit choice through.
	p.Env = append(p.Env, "CLAUDE_CODE_NO_FLICKER")
	return argv
}

// claudeSubcommands take no session flags; the note is only added to sessions.
var claudeSubcommands = []string{"agents", "attach", "auth", "auto-mode", "doctor", "gateway", "import", "install",
	"logs", "mcp", "plugin", "plugins", "purge", "respawn", "rm", "setup-token", "stop", "kill", "ultrareview", "update", "upgrade"}

// appendClaudePrompt is Claude's Instruct: the note goes into the system
// prompt, merged into the user's own --append-system-prompt if given.
func appendClaudePrompt(argv []string, note string) []string {
	if len(argv) == 0 || len(argv) > 1 && slices.Contains(claudeSubcommands, argv[1]) {
		return argv
	}
	const flag = "--append-system-prompt"
	out := slices.Clone(argv)
	for i, a := range out {
		if a == "--" {
			break
		}
		if v, ok := strings.CutPrefix(a, flag+"="); ok {
			out[i] = flag + "=" + v + "\n\n" + note
			return out
		}
		if a == flag && i+1 < len(out) {
			out[i+1] += "\n\n" + note
			return out
		}
	}
	return slices.Concat(argv[:1], []string{flag, note}, argv[1:])
}
