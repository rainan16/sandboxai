// Command sandboxai runs AI agents (or any command) inside a sandbox.
//
//	sandboxai run [flags] -- CMD [ARGS...]
//	sandboxai doctor
//	sandboxai version
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/rainan16/sandboxai/internal/backend"
	"github.com/rainan16/sandboxai/internal/platform"
	"github.com/rainan16/sandboxai/internal/policy"
	"github.com/rainan16/sandboxai/internal/session"
)

// multi is a repeatable, comma-splittable flag.
type multi []string

func (m *multi) String() string { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error {
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			*m = append(*m, x)
		}
	}
	return nil
}

var version = "0.0.1-dev"

// defaultAgent runs when no command is given.
const defaultAgent = "claude"

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}
	var code int
	switch os.Args[1] {
	case "run":
		code = cmdRun(os.Args[2:])
	case "allow":
		code = cmdAllow(os.Args[2:])
	case "strict":
		code = cmdStrict(os.Args[2:])
	case "doctor":
		code = cmdDoctor(os.Args[2:])
	case "login", "logout":
		code = cmdLogin(os.Args[1], os.Args[2:])
	case "version", "--version":
		fmt.Println("sandboxai", version)
	case "help", "-h", "--help":
		usage(os.Stdout)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		usage(os.Stderr)
		code = 2
	}
	os.Exit(code)
}

// banner heads the help: the name in figlet's standard font and the tagline, boxed.
const banner = "" +
	" +--------------------------------------------------------------------+\n" +
	" |   ____                     _  _                      _     ___     |\n" +
	" |  / ___|   __ _  _ __    __| || |__    ___  __  __   / \\   |_ _|    |\n" +
	" |  \\___ \\  / _` || '_ \\  / _` || '_ \\  / _ \\ \\ \\/ /  / _ \\   | |     |\n" +
	" |   ___) || (_| || | | || (_| || |_) || (_) | >  <  / ___ \\  | |     |\n" +
	" |  |____/  \\__,_||_| |_| \\__,_||_.__/  \\___/ /_/\\_\\/_/   \\_\\|___|    |\n" +
	" |                                                                    |\n" +
	" |  Contain any AI agent: files, network and keys under your control  |\n" +
	" +--------------------------------------------------------------------+\n"

// bannerAIFrom and bannerAITo: the columns of "AI" in the banner's art
// rows (lines 1-5), coloured on a terminal.
const bannerAIFrom, bannerAITo = 52, 66

// printBanner writes the banner, its border and "AI" in bright cyan on a
// terminal (plain in pipes, with NO_COLOR and on Windows, see platform.Colors).
func printBanner(w io.Writer) {
	f, isFile := w.(*os.File)
	color := isFile && platform.Colors(f)
	cyan := func(s string) string { return platform.SGR("96", s) }
	lines := strings.Split(strings.TrimSuffix(banner, "\n"), "\n")
	for i, line := range lines {
		if color {
			line = colorBannerLine(line, i, len(lines), cyan)
		}
		fmt.Fprintln(w, line)
	}
}

// colorBannerLine colours line i of n: the whole top and bottom border, the
// side bars, and the AI span in the art rows (1-5). Lines start with a space.
func colorBannerLine(line string, i, n int, c func(string) string) string {
	if i == 0 || i == n-1 {
		return " " + c(line[1:])
	}
	last := len(line) - 1
	mid := line[2:last]
	if i >= 1 && i <= 5 {
		mid = line[2:bannerAIFrom] + c(line[bannerAIFrom:bannerAITo]) + line[bannerAITo:last]
	}
	return " " + c("|") + mid + c("|")
}

// usage prints the full help: help and -h/--help on any command go to
// stdout (exit 0), usage errors to stderr.
func usage(w io.Writer) {
	printBanner(w)
	fmt.Fprint(w, `
Usage:
  sandboxai run [flags] -- COMMAND [ARGS...] any command
  sandboxai run [flags]                      no command: runs Claude Code
  sandboxai run [flags] claude [ARGS...]     agent preset: API route, login, config dir
  sandboxai run [flags] opencode [ARGS...]   agent preset: anthropic/openai keys (env or opencode auth), own sessions
  sandboxai run [flags] zsh|bash [ARGS...]   shell preset: own rc + history in ~/.local/state/sandboxai/shell/
  sandboxai allow [list]                     show saved allowances
  sandboxai allow KIND VALUE...              save, used by every run (KIND: net, read, write, env, git)
  sandboxai allow rm KIND VALUE...           remove
  sandboxai allow [rm] web-search            server-side web search in strict mode
  sandboxai allow [rm] local-ports           listen on local ports (dev servers), connect to localhost
  sandboxai strict [on|off]                  strict mode (default off): web content only from allowed hosts, no local ports
  sandboxai login claude                     save a one-year Claude token (runs claude setup-token) for long runs
  sandboxai logout claude                    delete the saved token
  sandboxai doctor [--test]                  check the host; --test also runs escape tests
  sandboxai doctor --fix-mcp                 make MCP servers doctor flags work inside (asks first)
  sandboxai doctor --fix-leftovers           Linux: remove empty files a killed run left (asks first)
  sandboxai version                          print the version

Run flags (before the command; anything after it goes to the command,
e.g. sandboxai run --dry-run claude, not sandboxai run claude --dry-run):
  --allow-read PATH     extra path the agent may read (repeatable)
  --allow-write PATH    extra path the agent may write (repeatable)
  --allow-net HOST      allow outbound HTTPS to HOST, e.g. github.com, *.npmjs.org, git.corp:8443 (repeatable)
  --secret NAME         give the agent an API via the proxy without the key: anthropic, openai
  --env NAME            pass a non-secret environment variable through (repeatable)
  --allow-git REPO      git push/fetch to HOST/OWNER/REPO with your host git login (repeatable)
  --strict              strict mode for this run: block the model API's own web tools
  --allow-web-search    in strict mode, still allow the model API's web search
  --allow-local-ports   listen on local ports (dev servers) and connect to localhost (off in strict mode)
  --policy FILE         JSON policy file (flags are added on top)
  --dry-run             print what would run, do not execute
  --srt                 with --dry-run: print only the srt settings JSON (export)
  -v                    log every proxied request

The agent never sees real API keys or your environment: everything is
stripped except PATH, HOME, LANG, TERM, USER, LOGNAME, SHELL, TMPDIR and
--env names.

API keys (--secret anthropic|openai):
  The command gets the API's base URL and a placeholder key. The real key
  (ANTHROPIC_API_KEY, OPENAI_API_KEY) stays on the host; the proxy adds it
  to each request. Only needed for your own commands (-- CMD): the claude
  and opencode presets set this up themselves.

Claude Code credential (claude preset), the first one found is used:
  1. ANTHROPIC_API_KEY
  2. CLAUDE_CODE_OAUTH_TOKEN   from claude setup-token, lasts a year
  3. sandboxai login claude    the same token, saved, no export needed
  4. your Claude login         renewed only when Claude Code runs on the host;
                               the run banner shows until when

Defaults (run from a project folder; ~ and / are refused):
  files    project folder read/write; the rest of your home hidden; credentials
           (~/.ssh, ~/.aws, Keychains, .env, ...) never readable; rc files,
           .git/hooks and agent settings never writable
  network  only allowed hosts (HTTPS); private and metadata addresses blocked,
           loopback too unless --allow-local-ports
  env      scrubbed as above; secret-looking --env names (*_TOKEN, *_KEY) refused
  git      your user.name/email and global ignore come in; the rest of
           ~/.gitconfig stays hidden (no aliases, unsigned commits).
           sandboxai allow read ~/.gitconfig opens all of it, tokens too.
           allow git github.com/me/proj: push and fetch that repo through the
           proxy, which adds your host git login (git credential fill: gh,
           glab, Credential Manager, Keychain); branch/tag deletion and force
           pushes refused; other repos on that host fetch-only if the host is
           allowed

Saved allowances live in ~/.config/sandboxai/config.json (host only; the
agent cannot read or change it) and add to the flags; changes apply on the
next run.
Domains: example.com or *.example.com (ports 443 and 80), or with :PORT for
that port only. Paths: not /, ~ or a parent of ~
(WSL2: not a Windows drive, /mnt or a Windows user profile).

Policy file (--policy FILE, JSON; adds to saved allowances and flags, never
drops a built-in deny): read_only, read_write, hide_read, deny, deny_write
(path lists), network.allow_domains, network.git_repos (HOST/OWNER/REPO),
network.routes, env, set_env, strict, allow_web_search, allow_local_ports,
workdir. It can widen access (a route sends a host secret upstream): only
use files you trust. A file inside the project is writable by the agent
unless its own deny_write lists it; keep it outside or list it.

When something is blocked (deliberate, not a bug):
  host     HTTP 403 "blocked by sandbox policy" / "host is not on the allow list";
           Node fetch: "fetch failed" or ENOTFOUND; other ports than 443/80
           need HOST:PORT (sandboxai allow net example.com:8443)
  folder   "Operation not permitted" (EPERM); Linux: "No such file or
           directory" (hidden), "Read-only file system"; home writes are discarded
  fix      on the host: sandboxai allow net|read|write VALUE, then restart the run

Signals:
  Ctrl-C                 goes to the command (the run goes on)
  SIGTERM, SIGHUP        stop the run
  SIGINT                 stops the run when not in a terminal

Exit codes:
  the command's code     normal end
  128+N                  signal N stopped the run (SIGINT: 130, SIGTERM: 143)
  0                      after Ctrl-C in a terminal (srt reports no signal)
  1                      sandboxai error, or doctor: host not ready
  2                      usage error

Examples:
  sandboxai run --allow-net github.com claude
  sandboxai run --dry-run -- env
  sandboxai allow net gitlab.com '*.gitlab.com'
  sandboxai allow git github.com/me/project

More: https://github.com/rainan16/sandboxai#readme
`)
}

// parseFlags parses a subcommand's flags; -h/--help prints the full help.
// It returns the exit code and whether to stop.
func parseFlags(fs *flag.FlagSet, args []string) (int, bool) {
	fs.Usage = func() {}
	switch err := fs.Parse(args); {
	case errors.Is(err, flag.ErrHelp):
		usage(os.Stdout)
		return 0, true
	case err != nil:
		fmt.Fprintln(os.Stderr, "see: sandboxai help")
		return 2, true
	}
	return 0, false
}

// parseArgs is parseFlags for commands without flags (allow, strict): it
// also takes -h/--help anywhere in args (`allow net -h`) and `help` as the
// first word, and returns the rest. Not `help` as the last word: that is a
// valid folder (`allow write help`).
func parseArgs(name string, args []string) ([]string, int, bool) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	if code, stop := parseFlags(fs, args); stop {
		return nil, code, true
	}
	rest := fs.Args()
	if slices.ContainsFunc(rest, func(a string) bool { return a == "-h" || a == "-help" || a == "--help" }) ||
		(len(rest) > 0 && rest[0] == "help") {
		usage(os.Stdout)
		return nil, 0, true
	}
	return rest, 0, false
}

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	polPath := fs.String("policy", "", "JSON policy file")
	dry := fs.Bool("dry-run", false, "print plan only")
	srtOut := fs.Bool("srt", false, "with --dry-run: print only the srt settings JSON")
	verbose := fs.Bool("v", false, "verbose proxy log")
	strict := fs.Bool("strict", false, "strict mode")
	webSearch := fs.Bool("allow-web-search", false, "server-side web search in strict mode")
	localPorts := fs.Bool("allow-local-ports", false, "listen on and connect to local ports")
	var reads, writes, nets, secrets, envs, gits multi
	fs.Var(&reads, "allow-read", "extra readable path")
	fs.Var(&writes, "allow-write", "extra writable path")
	fs.Var(&nets, "allow-net", "allowed host")
	fs.Var(&secrets, "secret", "API route preset")
	fs.Var(&envs, "env", "pass-through env var")
	fs.Var(&gits, "allow-git", "git repo to push to")
	if code, stop := parseFlags(fs, args); stop {
		return code
	}
	if *srtOut && !*dry {
		return fail(errors.New("--srt needs --dry-run"))
	}
	argv := fs.Args()
	if len(argv) == 0 {
		argv = []string{defaultAgent}
	}
	wd, err := os.Getwd()
	if err != nil {
		return fail(err)
	}
	pol, err := policy.Load(*polPath, wd)
	if err != nil {
		return fail(err)
	}
	cfgPath, cfg, err := policy.LoadUserConfig()
	if err != nil {
		return fail(err)
	}
	cfg.Apply(&pol)
	for _, r := range reads {
		pol.ReadOnly = append(pol.ReadOnly, absPath(r))
	}
	for _, w := range writes {
		pol.ReadWrite = append(pol.ReadWrite, absPath(w))
	}
	pol.Network.AllowDomains = append(pol.Network.AllowDomains, policy.LowerDomains(nets)...)
	pol.Env = append(pol.Env, envs...)
	pol.Network.GitRepos = append(pol.Network.GitRepos, gits...)
	pol.Strict = pol.Strict || *strict
	pol.AllowWebSearch = pol.AllowWebSearch || *webSearch
	pol.AllowLocalPorts = pol.AllowLocalPorts || *localPorts
	// Flags and saved entries get the same checks as a policy file.
	if err := pol.Validate(); err != nil {
		return fail(err)
	}
	// A preset that cannot start (F54) stops before anything asks the host
	// (git credentials, keys) or writes; a dry run still prints the plan.
	if err := pol.AgentRefusal(argv); err != nil {
		if !*dry {
			return fail(err)
		}
		platform.Warn(os.Stderr, "a real run stops here: "+err.Error())
	}
	for _, sname := range secrets {
		if err := pol.AddRoute(sname); err != nil {
			return fail(err)
		}
	}
	pol.AddGitRoutes()
	if !*dry {
		// Before ApplyAgent: the sandbox note lists only repos that can push.
		session.DropUnavailableGitRoutes(&pol, session.HostHeaders, os.Stderr)
	}
	p := platform.Detect()
	b, err := backend.Select(p)
	if err != nil {
		// Fail closed: never run unsandboxed.
		return fail(fmt.Errorf("cannot sandbox on this host: %w\nrun `sandboxai doctor` for details", err))
	}
	// `sandboxai run claude`: a known agent name adds its preset.
	agent := filepath.Base(argv[0])
	argv, ok := pol.ApplyAgent(argv)
	if !ok {
		agent = ""
	}
	if !*dry {
		if err := pol.MakeAgentLinks(); err != nil {
			return fail(err)
		}
	}
	// --srt prints only the settings; warnings and errors still show.
	info := io.Writer(os.Stderr)
	if *srtOut {
		info = io.Discard
	}
	if agent != "" {
		fmt.Fprintf(info, "sandboxai: agent preset %s\n", agent)
	}
	if n := cfg.Len(); n > 0 {
		fmt.Fprintf(info, "sandboxai: %d allow entries from %s\n", n, cfgPath)
	}
	if len(gits) > 0 {
		platform.Warn(info, gitCIWarning)
	}
	if n, hosts := pol.GitRouteRepos(); n > 0 {
		fmt.Fprintf(info, "sandboxai: git push allowed to %d repo(s) on %s with your host git login (pushes run that repo's CI)\n", n, strings.Join(hosts, ", "))
	}
	if pol.Strict {
		fmt.Fprintf(info, "sandboxai: strict mode (%s)\n", strictSummary(pol.AllowWebSearch))
	}
	switch {
	case pol.LocalPorts():
		fmt.Fprintln(info, "sandboxai: local ports allowed (agent can listen and reach any localhost service; a server bound to 0.0.0.0 is reachable from your network)")
	case pol.AllowLocalPorts:
		fmt.Fprintln(info, "sandboxai: local ports allowed but off in strict mode")
	}
	if root := hiddenRepoRoot(pol); root != "" {
		sub, _ := filepath.Rel(root, pol.Workdir)
		platform.Warn(info,
			fmt.Sprintf("started in the subfolder %s of the git repo %s", sub, root),
			fmt.Sprintf("the agent sees only %s: not the rest of the repo, its CLAUDE.md/AGENTS.md or .claude settings (Claude Code shows a Settings Error)", sub),
			fmt.Sprintf("fix: cd %s and start sandboxai again", root))
	}
	// Shown even with --srt: the plan opens a credential.
	warnOpenedDenies(os.Stderr, pol.OpenedDenies())
	if links := pol.LinkedConfig(); len(links) > 0 {
		platform.Warn(info,
			"agent config reached through a symlink is writable inside: "+strings.Join(describeLinks(pol.Workdir, links), ", "),
			"the agent can change what your agent loads on its next start outside the sandbox (skills, hooks, settings)",
			"fix: copy the folder instead of linking it")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigs, stopSignals := watchSignals(cancel, platform.InForeground)
	defer stopSignals()
	var logger *log.Logger
	if *verbose {
		logger = log.New(os.Stderr, "[sandboxai] ", log.LstdFlags)
	} else {
		logger = log.New(session.DenyOnly{}, "[sandboxai] ", 0)
	}
	headers := session.HostHeaders
	if *dry {
		headers = session.NoHeaders // a dry run reads no secret (no Keychain prompt)
	}
	sess, cleanup, err := session.Start(ctx, pol, argv, logger, headers)
	if err != nil {
		if code, ok := sigs.exitCode(); ok {
			return code
		}
		return fail(err)
	}
	defer cleanup()
	if *dry {
		if len(pol.AgentFiles) > 0 {
			fmt.Fprintf(info, "sandboxai: a real run creates %s with an empty config (F55)\n", strings.Join(pol.AgentFiles, ", "))
		}
	} else {
		// After Start, so a refused login or proxy leaves no files behind (an
		// srt start failure in Run still can: they hold an empty config only).
		res, err := pol.MakeAgentFiles()
		printAgentFiles(info, pol.Workdir, res, err)
		// It may have made .git/info (F55) after the deny list was built.
		for _, p := range policy.GitDenyWrite(pol.Workdir) {
			if !slices.Contains(sess.Policy.DenyWrite, p) {
				sess.Policy.DenyWrite = append(sess.Policy.DenyWrite, p)
			}
		}
	}
	if agent == "claude" {
		// After Start: a login that cannot be used has stopped the run there.
		printClaudeAuth(info, claudeAuth(time.Now(), !*dry))
	}
	if *dry {
		if code, ok := sigs.exitCode(); ok {
			return code
		}
		if *srtOut {
			js, err := b.Settings(sess)
			if err != nil {
				return fail(err)
			}
			fmt.Println(string(js))
			return 0
		}
		plan, err := b.Plan(sess)
		if err != nil {
			return fail(err)
		}
		fmt.Printf("backend: %s\n%s\n", b.Name(), plan)
		for _, r := range sess.Policy.Network.Routes {
			if r.Optional {
				fmt.Printf("note: route %s is optional: its host credential and API are checked at start (a dry run reads no secret)\n", r.Name)
			}
		}
		return 0
	}
	// F14: in herdr, report this pane so a herdr restart resumes the session
	// inside the sandbox, not with herdr's own `claude --resume`.
	flags := runFlags(args, fs.Args())
	herdr, inHerdr := herdrFromEnv(os.Getenv)
	herdr.hold = backend.NewSession
	var stopHerdr func() error // ends the report; nil when none was sent
	if id := policy.ClaudeResume(argv).ID; inHerdr && agent == "claude" && id != "" && platform.IsTerminal(os.Stdin) {
		self, _ := os.Executable()
		resume := resumeArgv(flags, "--resume", id)
		ok, warn := herdrCheck(ctx, herdr, resume, self, exec.LookPath)
		if warn != nil {
			platform.Warn(os.Stderr, warn...)
		}
		if ok && herdr.hold {
			// Claude's state for herdr (herdrRelay): a folder of this run,
			// writable inside, under /tmp like srt's own run folder.
			if dir, err := os.MkdirTemp("/tmp", "sandboxai-herdr-"); err == nil {
				defer os.RemoveAll(dir)
				if real, err := filepath.EvalSymlinks(dir); err == nil {
					dir = real
				}
				state := filepath.Join(dir, "state")
				if a, added := herdrWithHooks(sess.Argv, state); added {
					sess.Argv = a
					sess.Policy.ReadWrite = append(sess.Policy.ReadWrite, dir)
					herdr.state = state
				}
			}
			if herdr.state == "" { // F14
				platform.Warn(os.Stderr, "herdr shows no working/idle/blocked state for this pane",
					"sandboxai passes it with Claude hooks it adds through --settings, which this run sets itself (or no run folder in /tmp)")
			}
		}
		if ok {
			stopHerdr = herdrReportAsync(ctx, herdr, resume)
		}
	}
	sigs.running.Store(true)
	// G28: files that make host git run commands, but cannot all be
	// write-denied; compared right after the run.
	gitBefore := policy.GitSnapshot(pol.Workdir)
	code, err := b.Run(ctx, sess)
	changed, unchecked := gitBefore.Changed(pol.Workdir)
	warnGitChanges(os.Stderr, pol.Workdir, changed, unchecked)
	if stopHerdr != nil {
		// A failed report shows after the run, not over Claude's screen.
		if rerr := stopHerdr(); rerr != nil && !errors.Is(rerr, context.Canceled) {
			platform.Warn(os.Stderr, herdrCant, rerr.Error())
		}
		// Keep the pane resumable after a signal (herdr stopping ends the
		// run that way) and a crash; release it after a normal exit or a
		// start that failed (no session saved). Linux: herdr itself drops
		// the hold once the pane is back at its shell, so only herdr's own
		// stop (saved before the panes end) keeps it there.
		if _, stopped := sigs.exitCode(); !stopped && (err != nil || code == 0) {
			herdrRelease(herdr)
		}
	}
	// srt exits 0 when a signal killed the command, so 0 can't tell a stop
	// from success; an exit code the command chose itself (e.g. a TERM trap)
	// is kept.
	if sigCode, ok := sigs.exitCode(); ok && (err != nil || code == 0 || code > 128 || code < 0) {
		return sigCode
	}
	if err != nil {
		return fail(err)
	}
	// Without a terminal on stdin Claude runs as -p: no session to resume.
	if agent == "claude" && platform.IsTerminal(os.Stdin) {
		home, _ := os.UserHomeDir()
		saved := func(id string) bool { return policy.ClaudeSessionSaved(home, id) }
		if hint := claudeResumeHint(flags, policy.ClaudeResume(argv), saved, code); hint != "" {
			fmt.Fprintln(os.Stderr, hint)
		}
	}
	return code
}

// printAgentFiles reports what MakeAgentFiles did (F55).
func printAgentFiles(info io.Writer, workdir string, res policy.AgentFiles, err error) {
	if len(res.Created) > 0 {
		fmt.Fprintf(info, "sandboxai: created %s with an empty config ({}; .mcp.json: {\"mcpServers\":{}}; keybindings.json: {\"bindings\":[]}) (inside, a missing settings file is not a regular file and Claude Code refuses it, F55)\n", strings.Join(res.Created, ", "))
	}
	if len(res.Excluded) > 0 {
		fmt.Fprintf(info, "sandboxai: kept out of git status with .git/info/exclude: %s\n", strings.Join(res.Excluded, ", "))
	}
	if len(res.NotExcluded) > 0 {
		platform.Warn(os.Stderr, "not kept out of git (.git is not a folder: worktree, submodule or link): "+strings.Join(res.NotExcluded, ", "),
			"it will hold your own permission rules; fix: add .claude/settings.local.json to the repo's .gitignore")
	}
	if repoRoot(workdir) != "" && slices.ContainsFunc(res.Created, func(f string) bool {
		return filepath.Base(f) != "settings.local.json" && policy.Within(f, workdir)
	}) {
		fmt.Fprintln(info, "sandboxai: a created settings.json or .mcp.json is not hidden from git (meant to be shared once filled): commit it or add it to .gitignore; deleted, it comes back on the next run")
	}
	if err != nil {
		platform.Warn(os.Stderr, err.Error(),
			"a file not created gets a Settings Error in Claude Code (fix: create it on the host with {}, {\"mcpServers\":{}} for .mcp.json, {\"bindings\":[]} for keybindings.json); a file not excluded shows in git status")
	}
}

// runFlags are the sandboxai flags of `run` (args before the command).
func runFlags(args, cmd []string) []string {
	flags := args[:len(args)-len(cmd)]
	if len(flags) > 0 && flags[len(flags)-1] == "--" {
		flags = flags[:len(flags)-1]
	}
	return flags
}

// claudeResumeHint follows Claude's own exit line, "claude --resume ID",
// which would start Claude outside the sandbox (F53), with the command that
// resumes inside, with this run's flags. An exact ID only once Claude saved
// it (quitting before the first message saves nothing); --continue only
// after a clean exit (a failed --continue found no session).
func claudeResumeHint(flags []string, s policy.ClaudeSession, saved func(string) bool, code int) string {
	var argv []string
	switch {
	case s.ID != "" && saved(s.ID):
		argv = resumeArgv(flags, "--resume", s.ID)
	case s.Continue && code == 0:
		argv = resumeArgv(flags, "--continue")
	default:
		return ""
	}
	words := make([]string, len(argv))
	for i, w := range argv {
		words[i] = shellWord(w)
	}
	return fmt.Sprintf("sandboxai: resume in the sandbox: %s\n"+
		"           (not `claude --resume` above: it runs without the sandbox)", strings.Join(words, " "))
}

// resumeArgv is the command that resumes Claude inside the sandbox with this
// run's sandboxai flags: printed after Claude exits, and herdr's resume
// command (F14).
func resumeArgv(flags []string, resume ...string) []string {
	return slices.Concat([]string{"sandboxai", "run"}, flags, []string{"claude"}, resume)
}

// shellWord quotes s for a POSIX shell when it needs it.
func shellWord(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_=.,/:@+") == "" {
		return s
	}
	return policy.ShellQuote(s)
}

// runSignals tracks the signal that stopped a run.
type runSignals struct {
	running atomic.Bool  // the sandboxed command has started
	got     atomic.Int32 // first signal that cancelled the run, 0 if none
}

// exitCode is 128+signal (shell convention, e.g. 130 for SIGINT) if a
// signal stopped the run.
func (s *runSignals) exitCode() (int, bool) {
	n := s.got.Load()
	return 128 + int(n), n != 0
}

// watchSignals cancels the run on SIGTERM or SIGHUP; the backend then asks
// the sandbox to stop and the deferred cleanup removes the per-run dirs.
// In the terminal's foreground, Ctrl-C (SIGINT) reaches the sandboxed
// command straight from the terminal, so once the command runs we only
// swallow it here: cancelling would end an interactive shell or agent on
// every Ctrl-C. Outside it (no terminal, CI, background job, `timeout -s INT`)
// there is no interactive Ctrl-C to protect, and SIGINT stops the run like
// SIGTERM. foreground is asked per SIGINT: job control (Ctrl-Z, bg, fg) can
// move the run in and out of the foreground.
func watchSignals(cancel func(), foreground func() bool) (*runSignals, func()) {
	s := new(runSignals)
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for sig := range ch {
			if sig == os.Interrupt && s.running.Load() && foreground() {
				continue
			}
			if n, ok := sig.(syscall.Signal); ok {
				s.got.CompareAndSwap(0, int32(n))
			}
			cancel()
		}
	}()
	return s, func() { signal.Stop(ch); close(ch) }
}

// warnGitChanges reports, in red, git files changed during the run that make
// host git run commands, and an index that could no longer be listed
// (gitlinks unchecked) (G28). Nothing to report: no output.
func warnGitChanges(w io.Writer, workdir string, changed []string, unchecked bool) {
	if len(changed) == 0 && !unchecked {
		return
	}
	shown := make([]string, len(changed))
	for i, c := range changed {
		shown[i] = c
		if rel, err := filepath.Rel(workdir, c); err == nil && policy.Within(c, workdir) {
			shown[i] = rel
		}
	}
	if unchecked {
		shown = append(shown, "(the index could not be listed: gitlinks unchecked)")
	}
	text := "sandboxai: WARNING: changed during the run, read by host git (G28): " + strings.Join(shown, ", ") +
		"\n  the next git command here (yours, your editor's, your prompt's) may run what the agent wrote there" +
		"\n  check them before using git in this repo; remove what you did not make (e.g. rm .git/commondir)"
	if f, ok := w.(*os.File); ok {
		text = platform.Red(f, text)
	}
	fmt.Fprintln(w, text)
}

// gitCIWarning: a pushed branch runs that repo's CI (gap F51).
const gitCIWarning = "the agent can push new branches to allowed repos, and a push starts the repo's CI with the branch's own workflow files and code: " +
	"CI secrets available to push builds are then within the agent's reach. Allow only repos whose CI secrets you would hand the agent, " +
	"or keep secrets in protected environments/variables (docs/guide/usage.md)"

// hiddenRepoRoot returns the root of the git repo the workdir sits below
// when that root stays hidden inside (home, no grant), or "". Agents look
// for project settings at the repo root, so a run started in a subfolder
// loses them (Claude shows a Settings Error, F50).
func hiddenRepoRoot(pol policy.Policy) string {
	root := repoRoot(pol.Workdir)
	if root == "" || root == filepath.Clean(pol.Workdir) {
		return ""
	}
	in := func(dirs []string) bool {
		return slices.ContainsFunc(dirs, func(d string) bool { return policy.Within(root, d) })
	}
	if !in(pol.HideRead) || in(pol.ReadOnly) || in(pol.ReadWrite) {
		return ""
	}
	return root
}

// describeLinks renders links as "LINK -> TARGET", relative to the workdir
// when inside it. Targets are resolved paths, so they are compared with the
// resolved workdir (macOS: /var -> /private/var).
func describeLinks(workdir string, links []policy.ConfigLink) []string {
	rel := func(p, dir string) string {
		if r, err := filepath.Rel(dir, p); err == nil && policy.Within(p, dir) {
			return r
		}
		return p
	}
	real := workdir
	if r, err := filepath.EvalSymlinks(workdir); err == nil {
		real = r
	}
	var out []string
	for _, l := range links {
		out = append(out, rel(l.Link, workdir)+" -> "+rel(l.Target, real))
	}
	return out
}

// repoRoot returns the nearest folder at or above dir holding a .git entry
// (a directory, or a file in worktrees and submodules), or "".
func repoRoot(dir string) string {
	for d := filepath.Clean(dir); ; {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			return d
		}
		parent := filepath.Dir(d)
		if parent == d {
			return ""
		}
		d = parent
	}
}

func absPath(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			p = filepath.Join(h, p[1:])
		}
	}
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "sandboxai:", err)
	return 1
}
