package policy

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rainan16/sandboxai/internal/platform"
)

// Agent is a preset for `sandboxai run NAME`.
type Agent struct {
	// Setup adds what the agent needs to work (config dirs, API route, login)
	// and nothing more. It may adjust argv.
	Setup func(p *Policy, home string, argv []string) []string
	// Instruct hands the agent SandboxNote in its own way (system prompt,
	// config). nil for agents without a model, e.g. shells.
	// It may add to p (files, env) and to files under home.
	Instruct func(p *Policy, home string, argv []string, note string) []string
	// LocalPorts names why the command cannot start without local ports
	// ("" = it can), e.g. a private server the agent listens on (F54).
	// nil for agents that never need them.
	LocalPorts func(argv []string) string
}

// Agents are the known presets, by command name.
var Agents = map[string]Agent{
	"claude":   {Setup: claudeAgent, Instruct: appendClaudePrompt},
	"opencode": {Setup: openCodeAgent, Instruct: openCodeNote, LocalPorts: openCodeLocalPorts},
	"bash":     {Setup: shellAgent},
	"zsh":      {Setup: shellAgent},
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
	host := detect()
	grants := Grants{Workdir: p.Workdir, Read: slices.Clone(p.ReadOnly), Write: slices.Clone(p.ReadWrite),
		Strict: p.Strict, WebSearch: p.AllowWebSearch, AllowLocalPorts: p.AllowLocalPorts,
		Linux: host.OS == "linux", WSL: host.WSL == 2}
	argv = p.openAgentBinary(home, argv)
	argv = a.Setup(p, home, argv)
	grants.HelpInside = helpInside(p) // after Setup: counts the preset's grants and denies
	if a.Instruct != nil {
		grants.Hosts = p.Network.AllowDomains
		for _, r := range p.Network.GitRepos {
			grants.GitRepos = append(grants.GitRepos, NormalizeGitRepo(r))
		}
		argv = a.Instruct(p, home, argv, SandboxNote(grants))
	}
	return argv, true
}

// AgentRefusal stops a preset that cannot start without local ports when
// they are off (F54), before anything starts, with the fix: the agent's own
// error inside ("server exited") does not name the cause. Local ports stay
// the user's choice (ADR 0013): they also open every localhost service and
// listeners reachable from the network, so a preset never turns them on.
// Only macOS: Linux needs no allowance, each sandbox listens on its own
// loopback (P6).
func (p Policy) AgentRefusal(argv []string) error {
	a, ok := Agents[filepath.Base(argv[0])]
	if !ok || a.LocalPorts == nil || p.LocalPorts() || detect().OS != "darwin" {
		return nil
	}
	why := a.LocalPorts(argv)
	if why == "" {
		return nil
	}
	name := filepath.Base(argv[0])
	if p.Strict { // allowing them would not help: strict mode turns them off
		fix := "run without strict mode (`sandboxai strict off` if it is saved)"
		if !p.AllowLocalPorts {
			fix += " and with local ports allowed (`--allow-local-ports`)"
		}
		return fmt.Errorf("%s; on macOS that needs local ports, which strict mode turns off (F54)\nfix: %s", why, fix)
	}
	return fmt.Errorf("%s; on macOS that needs local ports (F54)\n"+
		"fix: `sandboxai run --allow-local-ports %s ...` for this run, or `sandboxai allow local-ports` for every run\n"+
		"local ports let the agent reach any localhost service and listen on your network (ADR 0013)", why, name)
}

// openAgentBinary: an agent installed in the hidden home (native Claude:
// ~/.local/bin/claude -> ~/.local/share/claude/versions/X) cannot start
// inside. Open only its real file read-only, never its folder (a bin folder
// holds other scripts), and start it through a link with the agent's own
// name in a sandboxai folder (agentLinkDir), so the process keeps its name
// (herdr finds "claude", multi-call binaries and shells see their name).
// A script (npm install) starts by its real path with its package folder
// open (scriptModulesDir): not through a link, which bwrap binds as a plain
// file, so the script's own path (Node: __dirname) would point away from its
// package. Left alone: a path the sandbox could have
// written (the preset's host checks must see it) and a binary outside home.
func (p *Policy) openAgentBinary(home string, argv []string) []string {
	bin, shim := p.lookAgent(home, argv[0])
	// An unresolved shim: never link or open the manager binary under the
	// agent's name.
	if bin == "" || shim == shimUnresolved {
		return argv
	}
	if _, ok := HostRunnable(bin, SandboxWritable(p.Workdir, p.ReadWrite, home)); !ok {
		return argv
	}
	real := realPath(bin)
	// The account home is hidden too when HOME points elsewhere (AccountHome).
	hidden := []string{realPath(home)}
	if acct := AccountHome(); acct != "" {
		hidden = append(hidden, realPath(acct))
	}
	inHome := func(path string) bool {
		return slices.ContainsFunc(hidden, func(d string) bool { return Within(path, d) })
	}
	if !inHome(real) {
		if shim == shimResolved {
			// The shim's folder may be hidden inside; its tool is not. By
			// the path the manager names, not its target: the process keeps its name.
			return append([]string{bin}, argv[1:]...)
		}
		return argv
	}
	if shebang, ok := readShebang(real); ok {
		// Its node_modules folder (npm, e.g. ~/.npm-global/lib/node_modules;
		// bun ~/.bun/install/global/node_modules) or, outside one, only the
		// file. Its interpreter must be readable too: under nvm node itself
		// sits in the hidden home (gaps F38).
		open := scriptModulesDir(real)
		p.ReadOnly = append(p.ReadOnly, open)
		readable := slices.Concat([]string{p.Workdir}, p.ReadOnly, p.ReadWrite)
		if in := scriptInterpreter(shebang); in != "" && inHome(in) &&
			!slices.ContainsFunc(readable, func(d string) bool { return Within(in, realPath(d)) }) {
			platform.Warn(os.Stderr, fmt.Sprintf("%s runs on %s, which is in your home folder (nvm?) and hidden inside: it may not start; install %s natively or outside home (gaps F38)", real, in, filepath.Base(argv[0])))
		}
		return append([]string{real}, argv[1:]...)
	}
	// Recorded only: MakeAgentLinks creates it right before a real run (not
	// in a dry run, not when the host is refused).
	link := filepath.Join(agentLinkDir(home, real), filepath.Base(argv[0]))
	if p.AgentLinks == nil {
		p.AgentLinks = map[string]string{}
	}
	p.AgentLinks[link] = real
	p.ReadOnly = append(p.ReadOnly, real, link)
	return append([]string{link}, argv[1:]...)
}

// hostBinary is the absolute host path of argv0 for a preset's host checks:
// the real binary when openAgentBinary swapped in a link (which does not
// exist yet in a dry run or before MakeAgentLinks), else found on PATH (for
// a version manager shim: the tool it starts); "" when not found.
func (p *Policy) hostBinary(home, argv0 string) string {
	bin, _ := p.lookAgent(home, argv0)
	return bin
}

// lookAgent is hostBinary. shim says whether PATH held a version manager
// shim: shimResolved, bin is the tool the manager names for it (ShimTool);
// shimUnresolved, bin is the shim itself, warned about once. A run then
// fails inside with "command not found", and the warning says why.
func (p *Policy) lookAgent(home, argv0 string) (bin string, shim shimState) {
	if real, ok := p.AgentLinks[argv0]; ok {
		return real, notShim
	}
	bin, err := exec.LookPath(argv0)
	if err != nil {
		return "", notShim
	}
	if abs, err := filepath.Abs(bin); err == nil {
		bin = abs
	}
	a, ok := p.shimTools[bin]
	if !ok {
		var err error
		a.tool, err = ShimTool(bin, argv0, home, SandboxWritable(p.Workdir, p.ReadWrite, home))
		switch {
		case err == nil:
			a.state = shimResolved
		case IsShim(err):
			a.state = shimUnresolved
			platform.Warn(os.Stderr, err.Error()+" (gaps F59)")
		}
		if p.shimTools == nil {
			p.shimTools = map[string]shimAnswer{}
		}
		p.shimTools[bin] = a // asked once per run, also when it failed
	}
	return cmp.Or(a.tool, bin), a.state
}

// shimState is what lookAgent found on PATH.
type shimState int

const (
	notShim shimState = iota
	shimResolved
	shimUnresolved
)

// shimAnswer is a cached ShimTool result.
type shimAnswer struct {
	tool  string
	state shimState
}

// MakeAgentLinks creates the links openAgentBinary recorded. Called by `run`
// after the backend accepted the host, never for a dry run.
func (p *Policy) MakeAgentLinks() error {
	for link, target := range p.AgentLinks {
		if err := makeSymlink(target, link); err != nil {
			return fmt.Errorf("cannot create the agent link %s: %w", link, err)
		}
	}
	return nil
}

// agentLinkDir holds the link to one binary: a folder per target (hash of
// its path), so a link is never repointed and a run started meanwhile never
// switches another run's binary (an agent update between two starts). Below
// home (hidden inside, not writable there), outside every sandbox-writable
// folder.
func agentLinkDir(home, target string) string {
	sum := sha256.Sum256([]byte(target))
	return filepath.Join(home, ".local", "state", "sandboxai", "bin", hex.EncodeToString(sum[:8]))
}

// tmpLinkAge: a temp link older than this belongs to a killed run.
var tmpLinkAge = time.Minute

// makeSymlink creates link -> target unless it is there already (rename of a
// temp link: never a half-made one), and removes links whose target is gone
// (old agent versions) and temp links of killed runs.
func makeSymlink(target, link string) error {
	dir := filepath.Dir(link)
	old, _ := filepath.Glob(filepath.Join(filepath.Dir(dir), "*", "*"))
	for _, l := range old {
		// A temp link left by a killed run; one younger than a minute may
		// belong to a run creating its link right now.
		if strings.Contains(filepath.Base(l), ".tmp-") {
			if fi, err := os.Lstat(l); err == nil && time.Since(fi.ModTime()) > tmpLinkAge {
				_ = os.Remove(l)
			}
			continue
		}
		if _, err := os.Stat(l); errors.Is(err, os.ErrNotExist) { // dangling: target removed
			_ = os.Remove(l)
			_ = os.Remove(filepath.Dir(l))
		}
	}
	if cur, err := os.Readlink(link); err == nil && cur == target {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := link + ".tmp-" + strconv.Itoa(os.Getpid())
	_ = os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, link); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// readShebang returns a script's first line after "#!" and whether path is
// a script at all.
func readShebang(path string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	b := make([]byte, 256)
	n, _ := io.ReadFull(f, b)
	line, ok := strings.CutPrefix(string(b[:n]), "#!")
	line, _, _ = strings.Cut(line, "\n")
	return line, ok
}

// scriptModulesDir is the node_modules folder holding script path (the
// outermost one: bun keeps the platform package, e.g. opencode-linux-x64,
// next to the package, npm nests it inside), or path itself outside one:
// never a bin folder, which holds other scripts. A pnpm shim (/bin/sh, in
// pnpm's bin folder) gets only itself (gaps F38).
func scriptModulesDir(path string) string {
	parts := strings.Split(path, string(filepath.Separator))
	if i := slices.Index(parts, "node_modules"); i > 0 && i < len(parts)-1 {
		return strings.Join(parts[:i+1], string(filepath.Separator))
	}
	return path
}

// scriptInterpreter is the real path of the interpreter a shebang line
// names (`#!/usr/bin/env node` looked up on PATH), "" when unknown.
func scriptInterpreter(shebang string) string {
	fields := strings.Fields(shebang)
	if len(fields) == 0 {
		return ""
	}
	name := fields[0]
	if filepath.Base(name) == "env" {
		name = ""
		for _, a := range fields[1:] {
			if !strings.HasPrefix(a, "-") && !strings.Contains(a, "=") {
				name = a
				break
			}
		}
		if name == "" {
			return ""
		}
		var err error
		if name, err = exec.LookPath(name); err != nil {
			return ""
		}
	}
	if abs, err := filepath.Abs(name); err == nil {
		name = abs
	}
	return realPath(name)
}

// Grants is what SandboxNote lists: the user's allow list, without the
// preset's own config dirs.
type Grants struct {
	Hosts []string
	// GitRepos may be pushed to through the git route (gap F46).
	GitRepos    []string
	Workdir     string
	Read, Write []string
	// Strict mode, and whether web search stays allowed in it.
	Strict, WebSearch bool
	// AllowLocalPorts: the user allowed local ports (dev servers); strict
	// mode still turns them off (LocalPortsOn).
	AllowLocalPorts bool
	// HelpInside: the sandboxai binary is readable inside, so the note can
	// point to `sandboxai help` (not when it sits in the hidden home).
	HelpInside bool
	// Linux: srt's bubblewrap path, where blocks look different (own
	// localhost, hidden files missing, home writes discarded). WSL: WSL2,
	// Windows drives hidden too.
	Linux, WSL bool
}

// helpInside reports whether the agent can run `sandboxai help`: the
// `sandboxai` on PATH is the running binary, and that binary is readable
// inside: not denied, and not in a hidden region such as home unless below a
// granted folder.
func helpInside(p *Policy) bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	exe = realPath(exe)
	onPath, err := exec.LookPath("sandboxai")
	if err != nil || realPath(onPath) != exe {
		return false
	}
	in := func(dirs []string) bool {
		return slices.ContainsFunc(dirs, func(d string) bool { return Within(exe, realPath(d)) })
	}
	// A deny wins over a folder grant, not over a grant of the denied path
	// or of something inside it (OpenedDenies, F63). Glob entries (**/.env)
	// never name the binary.
	opened := p.OpenedDenies()
	denied := slices.ContainsFunc(p.Deny, func(d string) bool {
		if hasWildcard(d) || !Within(exe, realPath(d)) {
			return false
		}
		return !slices.ContainsFunc(opened, func(o OpenedDeny) bool {
			return o.Deny == d && Within(exe, realPath(o.Grant))
		})
	})
	return !denied && (!in(p.HideRead) || in(slices.Concat([]string{p.Workdir}, p.ReadOnly, p.ReadWrite)))
}

// realPath resolves symlinks, so a symlinked home or grant still matches.
func realPath(path string) string {
	if r, err := filepath.EvalSymlinks(path); err == nil {
		return r
	}
	return filepath.Clean(path)
}

// Within reports whether path is dir or below it.
func Within(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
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
	files := "The home directory is hidden apart from these; system folders are readable but not writable. " +
		"Reading or writing anywhere else fails with \"Operation not permitted\" (EPERM) on purpose; it is not a permissions bug to fix. "
	if g.Linux {
		// Own network namespace: local ports work inside but are not the
		// host's, and srt cannot share them on Linux (gap P6).
		ports = "You have a private localhost: you may listen on local ports and connect to your own servers there, " +
			"but the user cannot open them from the host, and services on the host's localhost are unreachable (\"Connection refused\"); " +
			"sharing local ports with the host is not supported on Linux yet. " +
			"Unix sockets (for example the Docker socket) are blocked (\"Operation not permitted\"). "
		files = "The home directory is hidden apart from these: hidden files read as \"No such file or directory\". " +
			"System folders are readable but not writable (\"Read-only file system\"). " +
			"Writes elsewhere in the home directory seem to work but go to a temporary layer that is thrown away when the session ends, so keep your work in the writable folders. " +
			"These blocks are on purpose; they are not bugs to fix. "
	}
	if g.WSL {
		files += "The Windows drives are hidden too, apart from the folders above, and Windows programs (.exe) cannot be started. "
	}
	git := "git push (and fetching private repos) does not work: no git credential is in the sandbox. " +
		"The user can allow one repo with `sandboxai allow git HOST/OWNER/REPO` (or `sandboxai run --allow-git HOST/OWNER/REPO`); " +
		"until then commit here and let the user push from the host. "
	if len(g.GitRepos) > 0 {
		git = "git push and fetch work for these repos: " + list(g.GitRepos) + " (HTTPS and SSH remote URLs both; the sandbox adds the user's credential on the host, " +
			"so do not set up tokens, SSH keys or credential helpers). Deleting branches or tags and force pushes are refused " +
			"(\"[remote rejected] ... blocked by sandbox policy\"), so never rewrite pushed history; push a new branch instead. " +
			"Pushing to other repos is blocked; the user can allow one with `sandboxai allow git HOST/OWNER/REPO`. "
	}
	help := ""
	if g.HelpInside {
		help = " Run `sandboxai help` for the sandbox defaults and options; it works inside, but changing allowances only works on the host."
	}
	return "You are running inside sandboxai, a sandbox the user set up. Network and file access are limited to allow lists. " +
		"Allowed hosts: " + list(g.Hosts) + " (plus your model API; ports 443 and 80 unless a host lists its port). " +
		"Requests to any other host are blocked on purpose by this policy; it is not an outage or a bug. " + strict +
		"A block can show up as HTTP 403 (\"blocked by sandbox policy\", \"host is not on the allow list\", X-Proxy-Error header), " +
		"\"CONNECT tunnel failed, response 403\", or a generic fetch/DNS error such as \"fetch failed\" or ENOTFOUND for that host. " +
		"Writable folders: " + list(append([]string{g.Workdir}, g.Write...)) + ". " +
		"Extra read-only folders: " + list(g.Read) + ". " +
		files +
		ports +
		git +
		"When a host or folder is blocked, do not retry it or try other tools, URLs or paths to get around the block. " +
		"Tell the user what was blocked and that they can allow it on the host with `sandboxai allow net HOST` (`HOST:PORT` for a port other than 443 and 80), " +
		"`sandboxai allow read PATH` or `sandboxai allow write PATH` " +
		"(or `sandboxai run --allow-net HOST` / `--allow-read PATH` / `--allow-write PATH` for one run) and then restart the session." + help
}

// ShellDir is the sandbox shells' own dotfile dir: rc files and history.
// The real ~/.zshrc and ~/.bashrc stay hidden (they often hold `export KEY=`).
func ShellDir(home string) string {
	return filepath.Join(home, ".local", "state", "sandboxai", "shell")
}

// ShellProtected returns the rc files in ShellDir, read-only inside.
func ShellProtected(home string) []string {
	var out []string
	for _, f := range []string{".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout", ".bashrc", ".bash_profile", ".profile"} {
		out = append(out, filepath.Join(ShellDir(home), f))
	}
	return out
}

// shellAgent: interactive bash or zsh. Startup files and history come from
// ShellDir instead of the hidden home. History is writable; rc files are
// read-only inside (edit them on the host), so the agent cannot plant code
// that runs in a later session.
func shellAgent(p *Policy, home string, argv []string) []string {
	dir := ShellDir(home)
	_ = os.MkdirAll(dir, 0o700)
	p.ReadWrite = append(p.ReadWrite, dir)
	p.DenyWrite = append(p.DenyWrite, ShellProtected(home)...)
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

// Claude credentials on the host, in Claude Code's own order.
const (
	ClaudeAPIKey     = "ANTHROPIC_API_KEY"
	ClaudeSetupToken = "CLAUDE_CODE_OAUTH_TOKEN" // `claude setup-token`, about a year
	ClaudeSavedToken = "saved"                   // the same kind of token, saved by `sandboxai login claude`
	ClaudeHostLogin  = ""                        // subscription login, renewed only by Claude Code on the host
)

// ClaudeCredential says which host credential the claude preset injects:
// ANTHROPIC_API_KEY, else CLAUDE_CODE_OAUTH_TOKEN, else the saved token
// (ClaudeTokenPath), else the login. A host ANTHROPIC_AUTH_TOKEN (Claude Code
// ranks it first) is not used: it goes with the user's own gateway URL, and
// the preset always talks to api.anthropic.com.
func ClaudeCredential() string {
	for _, k := range []string{ClaudeAPIKey, ClaudeSetupToken} {
		if os.Getenv(k) != "" {
			return k
		}
	}
	if path, err := ClaudeTokenPath(); err == nil {
		if _, err := os.Stat(path); err == nil {
			return ClaudeSavedToken
		}
	}
	return ClaudeHostLogin
}

// claudeAgent: Claude Code.
//   - API: all calls go to the anthropic route with the credential
//     ClaudeCredential picks; none is visible inside. The tokens go as Bearer
//     with the OAuth beta flag, and the placeholder inside sits in
//     CLAUDE_CODE_OAUTH_TOKEN, so Claude Code sees a subscription token like
//     one from `claude setup-token` (subscription label, rate_limits in the
//     status line; F52). In ANTHROPIC_AUTH_TOKEN it would count as API billing.
//     On a 401 Claude Code keeps that token and does not adopt a stored login.
//   - Files: ~/.claude is writable (sessions, history), but the agent cannot
//     change its own settings, hooks, skills or plugins, and cannot read the
//     stored login. The host's ~/.claude.json stays hidden; see syncClaudeConfig.
func claudeAgent(p *Policy, home string, argv []string) []string {
	r := Presets["anthropic"]
	if c := ClaudeCredential(); c != ClaudeAPIKey {
		r.Source = "claude-oauth"
		switch c {
		case ClaudeSetupToken:
			r.Source = "claude-setup-token"
		case ClaudeSavedToken:
			r.Source = "claude-saved-token"
		}
		r.Header, r.Prefix = "Authorization", "Bearer "
		r.SecretFrom = ClaudeSetupToken
		r.AddHeader, r.AddValue = "anthropic-beta", "oauth-2025-04-20"
	}
	p.SetRoute(r)

	dir := filepath.Join(home, ".claude")
	for _, r := range syncClaudeConfig(home) {
		p.SetRoute(r)
	}
	p.ReadWrite = append(p.ReadWrite, dir)
	p.Deny = append(p.Deny, filepath.Join(dir, ".credentials.json"))
	_, protected := ClaudeConfigProtected(home)
	p.DenyWrite = append(p.DenyWrite, protected...)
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
	// the TUI falls back to the classic renderer and offers fullscreen, which
	// fails inside (gaps F14; doctor warns). Let the host's explicit choice through.
	p.Env = append(p.Env, "CLAUDE_CODE_NO_FLICKER")
	if detect().OS == "linux" {
		// ~/.claude/settings.local.json is not read, so it may stay missing.
		// keybindings.json: /dev/null there fails with EACCES (nodev mount),
		// which Claude shows in /status.
		p.addMissingSettings(filepath.Join(dir, "settings.json"), filepath.Join(dir, "keybindings.json"),
			filepath.Join(p.Workdir, ".claude", "settings.json"),
			filepath.Join(p.Workdir, ".claude", "settings.local.json"),
			filepath.Join(p.Workdir, ".mcp.json"))
	}
	return addClaudeSessionID(argv, newUUID)
}

// addMissingSettings records the settings files (and .mcp.json) that are
// missing in an existing folder. They are deny-write inside, and on Linux srt blocks a
// missing one by mounting /dev/null there; Claude Code (2.1.331) refuses a
// settings file that is not a regular file and skips it with a Settings
// Error (F55). A missing folder is fine: srt mounts an empty folder there.
func (p *Policy) addMissingSettings(files ...string) {
	for _, f := range files {
		if fi, err := os.Stat(filepath.Dir(f)); err != nil || !fi.IsDir() {
			continue
		}
		if _, err := os.Lstat(f); errors.Is(err, os.ErrNotExist) && !slices.Contains(p.AgentFiles, f) {
			p.AgentFiles = append(p.AgentFiles, f)
		}
	}
}

// emptyConfig is the content of a created file: an empty JSON object, but
// for .mcp.json and keybindings.json, where Claude Code reports `{}` as invalid.
func emptyConfig(f string) string {
	switch filepath.Base(f) {
	case ".mcp.json":
		return "{\"mcpServers\":{}}\n"
	case "keybindings.json":
		return "{\"bindings\":[]}\n"
	}
	return "{}\n"
}

// AgentFiles is what MakeAgentFiles did.
type AgentFiles struct {
	Created  []string // created with an empty config (emptyConfig)
	Excluded []string // of Created: settings.local.json added to the repo's .git/info/exclude
	// NotExcluded: settings.local.json created in a worktree or submodule
	// (.git is a file naming a folder the agent may have written): no line.
	NotExcluded []string
}

// MakeAgentFiles creates the files the preset recorded, each with an empty
// config (emptyConfig). Called by `run` right before the sandbox starts, never
// for a dry run. A file that appeared meanwhile (another run, the user) is
// kept; O_EXCL refuses a link at the file itself (a linked folder above it
// is the user's, G27). A created settings.local.json below the workdir goes
// into the local .git/info/exclude of the repo it is in, so it is not
// committed by accident: it would later share the user's own permission
// rules (F55). settings.json and .mcp.json are meant to be committed once
// they hold something, so an exclude line would hide them later; they show
// as untracked instead. One failure does not stop the other files.
func (p *Policy) MakeAgentFiles() (AgentFiles, error) {
	var res AgentFiles
	var errs []error
	root, gitFile := repoRoot(p.Workdir)
	for _, f := range p.AgentFiles {
		fh, err := os.OpenFile(f, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err == nil {
			_, err = fh.WriteString(emptyConfig(f))
			if cerr := fh.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				_ = os.Remove(f) // an empty file is refused as well, and kept by later runs
			}
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("cannot create %s: %w", f, err))
			continue
		}
		res.Created = append(res.Created, f)
		if filepath.Base(f) != "settings.local.json" {
			continue
		}
		if gitFile && Within(f, p.Workdir) {
			res.NotExcluded = append(res.NotExcluded, f)
			continue
		}
		// Through a linked .claude the file lands in the link's target, which
		// this repo's git never sees: no line then.
		realF, err1 := filepath.EvalSymlinks(f)
		realRoot, err2 := filepath.EvalSymlinks(root)
		if root == "" || !Within(f, p.Workdir) || err1 != nil || err2 != nil || !Within(realF, realRoot) {
			continue
		}
		rel, err := filepath.Rel(realRoot, realF)
		if err != nil {
			continue
		}
		if err := gitExclude(root, gitPattern(filepath.ToSlash(rel))); err != nil {
			errs = append(errs, fmt.Errorf("cannot add %s to %s/.git/info/exclude: %w", f, root, err))
			continue
		}
		res.Excluded = append(res.Excluded, f)
	}
	return res, errors.Join(errs...)
}

// repoRoot returns the nearest folder at or above dir holding a .git
// directory, or "". A .git file (worktree, submodule) is not followed: the
// folder it names may be the agent's; gitFile reports it.
func repoRoot(dir string) (root string, gitFile bool) {
	for d := filepath.Clean(dir); ; {
		if fi, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			if fi.IsDir() {
				return d, false
			}
			return "", true
		}
		parent := filepath.Dir(d)
		if parent == d {
			return "", false
		}
		d = parent
	}
}

// gitExclude adds pattern to root/.git/info/exclude unless it is there. No
// git runs: the agent can write files in .git (e.g. commondir, which points
// git at another config), and host git would then run the agent's config.
// Nothing on the way may be a link, checked again after opening (a parallel
// run's agent may swap them), so the line lands only in this repo's file.
func gitExclude(root, pattern string) error {
	if strings.ContainsAny(pattern, "\r\n") {
		return errors.New("the path holds a line break")
	}
	gitDir := filepath.Join(root, ".git")
	git, err := os.Lstat(gitDir)
	if err != nil || !git.IsDir() {
		return fmt.Errorf("%s is not a folder", gitDir)
	}
	info := filepath.Join(gitDir, "info")
	if err := os.Mkdir(info, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	dir, err := os.Lstat(info)
	if err != nil || !dir.IsDir() {
		return fmt.Errorf("%s is not a folder", info)
	}
	file := filepath.Join(info, "exclude")
	fh, err := os.OpenFile(file, os.O_RDWR|os.O_CREATE|os.O_APPEND|oNoFollow, 0o644)
	if err != nil {
		return err
	}
	err = appendOnce(fh, pattern, func(open os.FileInfo) error {
		for _, d := range []struct {
			path string
			was  os.FileInfo
		}{{gitDir, git}, {info, dir}} {
			if now, err := os.Lstat(d.path); err != nil || !os.SameFile(d.was, now) {
				return fmt.Errorf("%s changed while opening it", d.path)
			}
		}
		now, err := os.Lstat(file)
		if err != nil || !now.Mode().IsRegular() || !os.SameFile(now, open) {
			return fmt.Errorf("%s is not a regular file", file)
		}
		// A hard link the agent made would take the line to another file.
		if linkCount(open) > 1 {
			return fmt.Errorf("%s has other hard links: not written", file)
		}
		return nil
	})
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	return err
}

// appendOnce appends line to fh unless a line already says it (ignoring
// CR and trailing blanks), after check accepted the opened file. Of a file
// over 1 MiB only the last 4 KiB are read for the line.
func appendOnce(fh *os.File, line string, check func(os.FileInfo) error) error {
	open, err := fh.Stat()
	if err != nil {
		return err
	}
	if err := check(open); err != nil {
		return err
	}
	// The agent can write the file (G28): read a bounded amount only; of an
	// oversized one the tail, where an earlier run appended the line.
	const maxExclude, tail = 1 << 20, 4 << 10
	var old []byte
	if open.Size() > maxExclude {
		old = make([]byte, tail)
		n, err := fh.ReadAt(old, open.Size()-tail)
		if err != nil && err != io.EOF {
			return err
		}
		old = old[:n]
	} else if old, err = io.ReadAll(io.LimitReader(fh, maxExclude)); err != nil {
		return err
	}
	for _, l := range strings.Split(string(old), "\n") {
		if strings.TrimRight(l, " \t\r") == line {
			return nil
		}
	}
	if len(old) > 0 && old[len(old)-1] != '\n' {
		line = "\n" + line
	}
	_, err = fh.WriteString(line + "\n")
	return err
}

// gitPattern matches exactly the repo-relative path rel in a gitignore file.
func gitPattern(rel string) string {
	var b strings.Builder
	b.WriteByte('/')
	for _, r := range rel {
		if strings.ContainsRune(`\*?[!# `, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// claudeSubcommands take no session flags; the note is only added to sessions.
var claudeSubcommands = []string{"agents", "attach", "auth", "auto-mode", "doctor", "gateway", "import", "install",
	"logs", "mcp", "plugin", "plugins", "purge", "respawn", "rm", "setup-token", "stop", "kill", "ultrareview", "update", "upgrade"}

// claudeSettingsNote: Claude's settings files are deny-write inside
// (claudeAgent, ProjectAgentConfig), and Claude's own EPERM message does not
// say where to change them. Interactive sessions only: -p has no slash commands.
// Not /config: some of its options go to the sandbox's own .claude.json, which
// is writable and kept.
const claudeSettingsNote = " Your Claude Code settings files are read-only here on purpose: settings.json and settings.local.json " +
	"(in ~/.claude and in this project's .claude), and in ~/.claude also CLAUDE.md, hooks, skills, commands, agents, plugins and keybindings.json. " +
	"Saving to them fails with \"Operation not permitted\" (EPERM), so a /model choice, /permissions rules or memory edits last only for this session; " +
	"it is not a bug to work around. For a lasting change, tell the user to make it on the host (run `claude` outside the sandbox, or edit the file there); " +
	"for one run, `sandboxai run claude --model NAME`."

// claudePrint reports a one-shot run (-p, --print) before any "--".
func claudePrint(argv []string) bool {
	for _, a := range argv[1:] {
		if a == "--" {
			return false
		}
		if a == "-p" || a == "--print" {
			return true
		}
	}
	return false
}

// appendClaudePrompt is Claude's Instruct: the note goes into the system
// prompt, merged into the user's own --append-system-prompt if given.
func appendClaudePrompt(_ *Policy, _ string, argv []string, note string) []string {
	if len(argv) == 0 || claudeSubcommand(argv) {
		return argv
	}
	if !claudePrint(argv) {
		note += claudeSettingsNote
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
