// Command sandboxai runs AI agents (or any command) inside a sandbox.
//
//	sandboxai run [flags] -- CMD [ARGS...]
//	sandboxai doctor
//	sandboxai version
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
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
  sandboxai version                          print the version

Run flags (before the command; anything after it goes to the command,
e.g. sandboxai run --dry-run claude, not sandboxai run claude --dry-run):
  --allow-read PATH     extra path the agent may read (repeatable)
  --allow-write PATH    extra path the agent may write (repeatable)
  --allow-net HOST      allow outbound HTTPS to HOST, e.g. github.com, *.npmjs.org (repeatable)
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
next run. --policy can widen access: only use files you trust.
Domains: example.com or *.example.com. Paths: not /, ~ or a parent of ~
(WSL2: not a Windows drive, /mnt or a Windows user profile).

When something is blocked (deliberate, not a bug):
  host     HTTP 403 "blocked by sandbox policy" / "host is not on the allow list";
           Node fetch: "fetch failed" or ENOTFOUND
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
	cfgPath, err := policy.ConfigPath()
	if err != nil {
		return fail(err)
	}
	cfg, err := policy.LoadConfig(cfgPath)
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
	pol.Network.AllowDomains = append(pol.Network.AllowDomains, nets...)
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
	sigs.running.Store(true)
	code, err := b.Run(ctx, sess)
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
		if hint := claudeResumeHint(runFlags(args, fs.Args()), policy.ClaudeResume(argv), saved, code); hint != "" {
			fmt.Fprintln(os.Stderr, hint)
		}
	}
	return code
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
	var resume string
	switch {
	case s.ID != "" && saved(s.ID):
		resume = "--resume " + s.ID
	case s.Continue && code == 0:
		resume = "--continue"
	default:
		return ""
	}
	words := []string{"sandboxai", "run"}
	for _, f := range flags {
		words = append(words, shellWord(f))
	}
	return fmt.Sprintf("sandboxai: resume in the sandbox: %s claude %s\n"+
		"           (not `claude --resume` above: it runs without the sandbox)", strings.Join(words, " "), resume)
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

// cmdAllow shows and edits the saved allowances in the user config.
func cmdAllow(args []string) int {
	args, code, stop := parseArgs("allow", args)
	if stop {
		return code
	}
	path, err := policy.ConfigPath()
	if err != nil {
		return fail(err)
	}
	// Not validated on read: an entry a newer check rejects must stay
	// listable and removable.
	cfg, err := policy.ReadConfig(path)
	if err != nil {
		return fail(err)
	}
	if len(args) == 0 || args[0] == "list" {
		fmt.Println(path)
		if cfg.Len() == 0 {
			fmt.Println("  (empty)")
		}
		for _, kind := range policy.ConfigKinds {
			list, _ := cfg.List(kind)
			for _, v := range *list {
				fmt.Printf("  %-6s %s\n", kind, v)
			}
		}
		if cfg.AllowWebSearch {
			fmt.Println("  web-search")
		}
		if cfg.AllowLocalPorts {
			fmt.Println("  local-ports")
		}
		fmt.Printf("strict mode: %s\n", onOff(cfg.Strict))
		return 0
	}
	remove := args[0] == "rm"
	if remove {
		args = args[1:]
	}
	if len(args) == 1 && (args[0] == "web-search" || args[0] == "local-ports") {
		name, flag, note := args[0], &cfg.AllowWebSearch, " (takes effect in strict mode)"
		if name == "local-ports" {
			if !remove && runtime.GOOS == "linux" {
				// Saved, it would make every run refuse to start (gap P6).
				return fail(errors.New("local ports are not supported on Linux yet: srt gives the sandbox its own localhost, so the host could not open a dev server"))
			}
			flag, note = &cfg.AllowLocalPorts, " (the agent can also reach any service on localhost; off in strict mode)"
			if cfg.Strict {
				note = " (no effect now: strict mode is on and keeps local ports off; `sandboxai strict off` to use it)"
			}
		}
		if *flag == !remove {
			fmt.Printf("%s already %s\n", name, map[bool]string{true: "allowed", false: "not allowed"}[!remove])
			return 0
		}
		*flag = !remove
		if err := cfg.Save(path); err != nil {
			return fail(err)
		}
		if remove {
			fmt.Println("removed " + name)
		} else {
			fmt.Println("added " + name + note)
		}
		return 0
	}
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: sandboxai allow [rm] net|read|write|env|git VALUE... | sandboxai allow [rm] web-search|local-ports")
		return 2
	}
	kind, values := args[0], args[1:]
	list, err := cfg.List(kind)
	if err != nil {
		return fail(err)
	}
	for _, v := range values {
		switch kind {
		case "read", "write":
			v = absPath(v)
		case "git":
			v = policy.NormalizeGitRepo(v)
		}
		if !remove {
			if err := validateAllow(kind, v); err != nil {
				return fail(err)
			}
		}
		switch {
		case remove && slices.Contains(*list, v):
			*list = slices.DeleteFunc(*list, func(x string) bool { return x == v })
			fmt.Printf("removed %s %s\n", kind, v)
		case remove:
			fmt.Fprintf(os.Stderr, "not saved: %s %s\n", kind, v)
		case slices.Contains(*list, v):
			fmt.Printf("already saved: %s %s\n", kind, v)
		default:
			*list = append(*list, v)
			fmt.Printf("added %s %s\n", kind, v)
			if kind == "git" {
				platform.Warn(os.Stderr, gitCIWarning)
			}
		}
	}
	if err := cfg.Save(path); err != nil {
		return fail(err)
	}
	return 0
}

// cmdStrict shows or sets strict mode in the user config.
func cmdStrict(args []string) int {
	args, code, stop := parseArgs("strict", args)
	if stop {
		return code
	}
	path, err := policy.ConfigPath()
	if err != nil {
		return fail(err)
	}
	cfg, err := policy.ReadConfig(path)
	if err != nil {
		return fail(err)
	}
	switch {
	case len(args) == 0:
		fmt.Printf("strict mode: %s\n", onOff(cfg.Strict))
		if cfg.Strict {
			fmt.Println("  " + strictSummary(cfg.AllowWebSearch))
		}
		return 0
	case len(args) == 1 && (args[0] == "on" || args[0] == "off"):
		cfg.Strict = args[0] == "on"
		if err := cfg.Save(path); err != nil {
			return fail(err)
		}
		fmt.Printf("strict mode: %s\n", onOff(cfg.Strict))
		if !cfg.Strict && cfg.AllowLocalPorts && runtime.GOOS == "linux" {
			platform.Warn(os.Stderr, "local ports are saved but not supported on Linux: runs are refused until `sandboxai allow rm local-ports`")
		}
		return 0
	}
	fmt.Fprintln(os.Stderr, "usage: sandboxai strict [on|off]")
	return 2
}

// strictSummary says what strict mode blocks.
func strictSummary(webSearch bool) string {
	if webSearch {
		return "model API web fetch, MCP connector and local ports blocked; web search allowed"
	}
	return "model API web search, web fetch, MCP connector and local ports blocked; `sandboxai allow web-search` re-enables search"
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// gitCIWarning: a pushed branch runs that repo's CI (gap F51).
const gitCIWarning = "the agent can push new branches to allowed repos, and a push starts the repo's CI with the branch's own workflow files and code: " +
	"CI secrets available to push builds are then within the agent's reach. Allow only repos whose CI secrets you would hand the agent, " +
	"or keep secrets in protected environments/variables (docs/guide/usage.md)"

// validateAllow checks one entry before `sandboxai allow` saves it.
func validateAllow(kind, v string) error {
	switch kind {
	case "net":
		return policy.ValidateDomain(v)
	case "read", "write":
		return policy.ValidatePath(v)
	case "env":
		return policy.ValidateEnv(v)
	case "git":
		return policy.ValidateGitRepo(v)
	}
	return nil
}

func cmdDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	test := fs.Bool("test", false, "run escape tests")
	if code, stop := parseFlags(fs, args); stop {
		return code
	}
	p := platform.Detect()
	fmt.Printf("sandboxai %s  %s/%s\n\n", version, p.OS, p.Arch)
	// srt sets SANDBOX_RUNTIME inside. Doctor checks the host: inside, its
	// config and agent settings are hidden on purpose and every check would
	// report that as a problem.
	if os.Getenv("SANDBOX_RUNTIME") != "" {
		fmt.Println("running inside a sandbox: doctor checks the host, run it there")
		fmt.Println("(sandbox defaults and options: `sandboxai help`)")
		return 0
	}

	fmt.Println("requirements")
	failed := 0
	for _, r := range backend.Requirements(p) {
		switch {
		case r.OK:
			detail := r.Have
			if r.Want != "" && r.Want != r.Have {
				detail += "  (need " + r.Want + ")"
			}
			doctorLine("ok", r.Name, detail)
		default:
			failed++
			doctorLine("FAIL", r.Name, r.Problem)
		}
	}

	fmt.Println("\nagent: Claude Code")
	if out, err := exec.Command("claude", "--version").Output(); err == nil {
		v, _, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
		if platform.VersionLess(v, policy.ClaudeTestedVersion) {
			doctorLine("warn", "claude", fmt.Sprintf("%s (tested with >= %s; the preset may not work, update Claude Code)", v, policy.ClaudeTestedVersion))
		} else {
			doctorLine("ok", "claude", v)
		}
		warnClaudeTUI()
		warnClaudeModel()
	} else {
		doctorLine("warn", "claude", "not found in PATH (needed for `sandboxai run` without a command)")
	}
	for _, n := range claudeAuth(time.Now(), true) {
		status := "info"
		if n.warn {
			status = "warn"
		}
		doctorLine(status, "auth", n.text)
	}
	warnClaudeSettingsSecrets()
	doctorOpenCode()

	fmt.Println("\nconfig")
	if path, err := policy.ConfigPath(); err == nil {
		if cfg, err := policy.LoadConfig(path); err != nil {
			failed++
			doctorLine("FAIL", "allow", err.Error())
		} else {
			doctorLine("info", "allow", fmt.Sprintf("%d saved entries in %s (`sandboxai allow`)", cfg.Len(), path))
			if cfg.Strict {
				doctorLine("info", "strict", "on: "+strictSummary(cfg.AllowWebSearch))
			} else {
				doctorLine("info", "strict", "off (`sandboxai strict on`: web content only from allowed hosts)")
			}
			linuxPorts := "saved local ports are not supported on Linux (runs are refused; `sandboxai allow rm local-ports`)"
			switch {
			case p.OS == "linux" && policy.LocalPortsOn(cfg.AllowLocalPorts, cfg.Strict):
				failed++
				doctorLine("FAIL", "ports", linuxPorts)
			case p.OS == "linux" && cfg.AllowLocalPorts:
				doctorLine("warn", "ports", "strict mode keeps them off now; "+linuxPorts)
			case policy.LocalPortsOn(cfg.AllowLocalPorts, cfg.Strict):
				doctorLine("warn", "ports", "local ports allowed in every run: the agent can reach any localhost service (`sandboxai allow rm local-ports`)")
			case cfg.AllowLocalPorts:
				doctorLine("info", "ports", "local ports allowed but off in strict mode")
			}
		}
	}
	doctorHome()
	doctorLinkedConfig()

	if failed > 0 {
		fmt.Println("\n" + platform.Red(os.Stdout, fmt.Sprintf("not ready: %d problem(s); sandboxai refuses to run until fixed", failed)))
		return 1
	}
	if *test {
		return escapeTests(p)
	}
	fmt.Println("\nready. next: `sandboxai run` (starts Claude Code), `sandboxai doctor --test` (escape tests)")
	return 0
}

// doctorOpenCode reports the opencode preset, only when OpenCode is installed.
func doctorOpenCode() {
	bin, err := exec.LookPath("opencode")
	if err != nil {
		return
	}
	fmt.Println("\nagent: opencode")
	// The same check as a run from this folder with the saved allowances.
	home, _ := os.UserHomeDir()
	cwd, _ := os.Getwd()
	var saved []string
	if path, err := policy.ConfigPath(); err == nil {
		if cfg, err := policy.LoadConfig(path); err == nil {
			saved = cfg.AllowWrite
		}
	}
	hostBin, ok := policy.HostRunnable(bin, policy.SandboxWritable(cwd, saved, home))
	if !ok {
		doctorLine("warn", "opencode", bin+" is in a folder a sandbox can write (here, a saved write allowance, srt's /tmp/claude or the preset's dir): not run on the host")
		return
	}
	out, err := policy.HostOpenCode(hostBin, "--version")
	v := openCodeVersion.FindString(string(out))
	switch {
	case err != nil || v == "":
		doctorLine("warn", "opencode", fmt.Sprintf("version unknown (%q); the preset needs OpenCode >= %s", strings.TrimSpace(string(out)), policy.OpenCodeTestedVersion))
	case platform.VersionLess(v, policy.OpenCodeTestedVersion):
		doctorLine("warn", "opencode", fmt.Sprintf("%s (tested with >= %s; the preset needs OpenCode 2, update OpenCode)", v, policy.OpenCodeTestedVersion))
	default:
		doctorLine("ok", "opencode", v)
	}
	doctorLine("info", "auth", "anthropic, openai: host env or `opencode auth login`")
	doctorLine("", "", "GitHub Copilot: its login (github.com accounts)")
	doctorLine("", "", "not routed: other providers, other OAuth logins")
	doctorLine("info", "sessions", "the sandbox keeps its own in "+policy.OpenCodeDir("~"))
	warnOpenCodeConfigSecrets()
}

var openCodeVersion = regexp.MustCompile(`\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?`)

// warnOpenCodeConfigSecrets flags secrets in the OpenCode config files. The
// opencode preset grants the config dir read access (agents, plugins,
// commands), so a key written there is readable by the sandboxed agent.
// Checks the JSON(C) files in the config dir, not agents, commands or plugins.
func warnOpenCodeConfigSecrets() {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	dir := policy.OpenCodeHostDirs(home).Config
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	more, _ := filepath.Glob(filepath.Join(dir, "*.jsonc"))
	for _, path := range append(files, more...) {
		if filepath.Base(path) == "service.json" {
			continue // the service password: hidden inside by the preset
		}
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		found, err := openCodeSecrets(b)
		if err != nil {
			doctorLine("warn", "config", fmt.Sprintf("%s could not be checked for keys (%v); it is readable by the sandboxed agent", path, err))
			continue
		}
		if len(found) > 0 {
			doctorLine("warn", "config", fmt.Sprintf("%s has %s: readable by the sandboxed agent; use `opencode auth login`, env vars on the host or {env:VAR} instead",
				path, strings.Join(found, ", ")))
		}
	}
}

// openCodeSecretKeys are config keys whose values are usually secrets;
// openCodeSecretMaps hold name/value pairs (MCP headers and environment),
// where only secret-looking names count (NODE_ENV does not, API_TOKEN does).
var (
	openCodeSecretKeys = []string{"apikey", "api_key", "token", "authorization", "clientsecret", "client_secret", "secret", "password"}
	openCodeSecretMaps = []string{"headers", "environment"}
)

// openCodeSecrets returns the secret-holding keys in a JSONC config that
// carry a literal value: not empty and not an OpenCode reference
// ({env:VAR}, {file:PATH}), which keeps the secret out of the file.
func openCodeSecrets(b []byte) ([]string, error) {
	var v any
	if err := json.Unmarshal(jsoncToJSON(b), &v); err != nil {
		return nil, err
	}
	var found []string
	var literal func(v any) bool
	literal = func(v any) bool {
		switch v := v.(type) {
		case string:
			return v != "" && !strings.HasPrefix(v, "{env:") && !strings.HasPrefix(v, "{file:")
		case map[string]any:
			for _, x := range v {
				if literal(x) {
					return true
				}
			}
		case []any:
			return slices.ContainsFunc(v, literal)
		}
		return false
	}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, x := range v {
				hit := slices.Contains(openCodeSecretKeys, strings.ToLower(k)) && literal(x)
				if m, ok := x.(map[string]any); ok && slices.Contains(openCodeSecretMaps, strings.ToLower(k)) {
					for name, val := range m {
						hit = hit || policy.SecretName(name) && literal(val)
					}
				}
				if hit {
					if !slices.Contains(found, k) {
						found = append(found, k)
					}
					continue
				}
				walk(x)
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(v)
	slices.Sort(found)
	return found, nil
}

// jsoncToJSON drops JSONC comments, then trailing commas, outside strings.
func jsoncToJSON(b []byte) []byte {
	// pass calls drop(i) for each byte outside strings; it returns how many
	// bytes to drop from there.
	pass := func(b []byte, drop func(i int) int) []byte {
		var out []byte
		inStr := false
		for i := 0; i < len(b); i++ {
			c := b[i]
			if inStr {
				out = append(out, c)
				if c == '\\' && i+1 < len(b) {
					i++
					out = append(out, b[i])
				} else if c == '"' {
					inStr = false
				}
				continue
			}
			if n := drop(i); n > 0 {
				i += n - 1
				continue
			}
			inStr = c == '"'
			out = append(out, c)
		}
		return out
	}
	b = pass(b, func(i int) int {
		switch {
		case b[i] == '/' && i+1 < len(b) && b[i+1] == '/':
			if n := bytes.IndexByte(b[i:], '\n'); n >= 0 {
				return n
			}
			return len(b) - i
		case b[i] == '/' && i+1 < len(b) && b[i+1] == '*':
			if n := bytes.Index(b[i+2:], []byte("*/")); n >= 0 {
				return n + 4
			}
			return len(b) - i
		}
		return 0
	})
	return pass(b, func(i int) int {
		if b[i] != ',' {
			return 0
		}
		rest := bytes.TrimLeft(b[i+1:], " \t\r\n")
		if len(rest) > 0 && (rest[0] == '}' || rest[0] == ']') {
			return 1
		}
		return 0
	})
}

// doctorHome reports a HOME other than the account's own (a test, a
// launcher): both stay hidden, so tools installed under the account home
// cannot start inside, and saved allowances come from $HOME.
func doctorHome() {
	acct := policy.AccountHome()
	if acct == "" {
		return
	}
	if home, err := os.UserHomeDir(); err != nil || home == "" {
		doctorLine("info", "home", fmt.Sprintf("HOME is unset; your account home %s stays hidden inside", acct))
	} else {
		doctorLine("info", "home", fmt.Sprintf("HOME=%s is not your account home %s: both hidden inside; saved allowances and agent state follow HOME", home, acct))
	}
	if dir := pathUnder(acct, os.Getenv("PATH")); dir != "" {
		doctorLine("warn", "home", fmt.Sprintf("PATH has %s (account home): tools there fail inside with \"Operation not permitted\" (an agent preset's own binary still starts); run with your real HOME", dir))
	}
}

// pathUnder returns the first absolute PATH entry inside dir, or "".
func pathUnder(dir, pathEnv string) string {
	for _, p := range filepath.SplitList(pathEnv) {
		if filepath.IsAbs(p) && policy.Within(p, dir) {
			return p
		}
	}
	return ""
}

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

// doctorLinkedConfig: the G27 check for a claude run from this folder with
// the saved allowances (not the preset's other side effects, not flags).
func doctorLinkedConfig() {
	wd, err := os.Getwd()
	if err != nil {
		return
	}
	pol := policy.Default(wd)
	if path, err := policy.ConfigPath(); err == nil {
		if cfg, err := policy.LoadConfig(path); err == nil {
			cfg.Apply(&pol)
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dir, protected := policy.ClaudeConfigProtected(home)
		pol.ReadWrite = append(pol.ReadWrite, dir)
		pol.DenyWrite = append(pol.DenyWrite, protected...)
	}
	if links := pol.LinkedConfig(); len(links) > 0 {
		doctorLine("warn", "linked config", "writable inside, loaded by your agent outside the sandbox: "+
			strings.Join(describeLinks(wd, links), ", ")+" (copy the folder instead of linking it)")
	}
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

func doctorLine(status, name, detail string) {
	line := fmt.Sprintf("  %-5s %-13s %s", status, name, detail)
	switch status {
	case "warn":
		line = platform.Yellow(os.Stdout, line)
	case "FAIL":
		line = platform.Red(os.Stdout, line)
	}
	fmt.Println(line)
}

// warnClaudeSettingsSecrets flags secrets stored in ~/.claude/settings*.json.
// The claude preset grants ~/.claude read access so Claude Code can read its own
// config (model, permissions, hooks); settings.json is therefore readable by the
// sandboxed agent. That is fine for config but not for secrets: an `env` block or
// an `apiKeyHelper` there is exposed inside the sandbox. Keep secrets on the host
// (ADR 0005), not in settings.
func warnClaudeSettingsSecrets() {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	for _, name := range []string{"settings.json", "settings.local.json"} {
		path := filepath.Join(home, ".claude", name)
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var s struct {
			Env          map[string]json.RawMessage `json:"env"`
			APIKeyHelper string                     `json:"apiKeyHelper"`
		}
		if json.Unmarshal(b, &s) != nil {
			continue
		}
		var found []string
		if len(s.Env) > 0 {
			found = append(found, fmt.Sprintf("env (%d var(s))", len(s.Env)))
		}
		if s.APIKeyHelper != "" {
			found = append(found, "apiKeyHelper")
		}
		if len(found) > 0 {
			doctorLine("warn", "settings", fmt.Sprintf("~/.claude/%s has %s: readable by the sandboxed agent; keep secrets on the host, not in settings",
				name, strings.Join(found, ", ")))
		}
	}
}

// warnClaudeTUI: without a host choice of renderer Claude Code decides by a
// rollout flag it cannot check inside (nonessential traffic is off), so it
// offers fullscreen in every sandboxed session; answering yes there needs a
// settings write (read-only inside) and a restart, and the session breaks
// (gaps F14).
func warnClaudeTUI() {
	if _, ok := os.LookupEnv("CLAUDE_CODE_NO_FLICKER"); ok {
		return
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	// User, project (this folder) and managed (admin) settings, incl. the
	// managed drop-in folder: Linux/WSL, macOS. No user-level
	// settings.local.json: that name is read in projects only.
	paths := []string{filepath.Join(home, ".claude", "settings.json"),
		filepath.Join(".claude", "settings.json"), filepath.Join(".claude", "settings.local.json")}
	for _, d := range []string{"/etc/claude-code", "/Library/Application Support/ClaudeCode"} {
		paths = append(paths, filepath.Join(d, "managed-settings.json"))
		more, _ := filepath.Glob(filepath.Join(d, "managed-settings.d", "*.json"))
		paths = append(paths, more...)
	}
	for _, path := range paths {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var s map[string]json.RawMessage
		if json.Unmarshal(b, &s) == nil && s["tui"] != nil && string(s["tui"]) != "null" {
			return
		}
	}
	doctorLine("warn", "tui", "no renderer chosen on the host: Claude Code offers fullscreen inside, and \"Yes\" there breaks the session; "+
		"choose on the host: `\"tui\": \"fullscreen\"` in ~/.claude/settings.json (or answer \"Not now\" inside)")
}

// warnClaudeModel: inside, Claude talks to our proxy (ANTHROPIC_BASE_URL), so
// it only knows the models built into its version; on the host the account
// tells it about newer ones. A newer model set on the host gets "Model ... isn't
// recognized" inside and a 200k window (1M models compact early). Claude's
// bundle (native binary or npm cli.js) holds every model ID it knows.
func warnClaudeModel() {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	// Precedence low to high: user, project, project local.
	var model string
	for _, path := range []string{filepath.Join(home, ".claude", "settings.json"),
		filepath.Join(".claude", "settings.json"), filepath.Join(".claude", "settings.local.json")} {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var s struct {
			Model string `json:"model"`
		}
		if json.Unmarshal(b, &s) == nil && s.Model != "" {
			model = s.Model
		}
	}
	id := claudeModelID(model)
	if id == "" {
		return
	}
	bin, err := exec.LookPath("claude")
	if err != nil {
		return
	}
	if bin, err = filepath.EvalSymlinks(bin); err != nil {
		return
	}
	known, err := fileContains(bin, id, "claude-opus-")
	// No model IDs at all: a wrapper script, not the bundle; nothing to judge.
	if err != nil || !known["claude-opus-"] || known[id] {
		return
	}
	doctorLine("warn", "model", id+" needs a newer Claude Code")
	prefix := "update: "
	for _, c := range claudeUpdateCommands(bin) {
		doctorLine("", "", prefix+c)
		prefix = "        "
	}
}

// claudeUpdateCommands names the update for the install the binary comes from.
// Homebrew's claude-code cask lags behind releases; claude-code@latest follows them.
func claudeUpdateCommands(bin string) []string {
	switch p := filepath.ToSlash(bin); {
	case strings.Contains(p, "/Caskroom/claude-code@latest/"):
		return []string{"brew upgrade --cask claude-code@latest"}
	case strings.Contains(p, "/Caskroom/claude-code/"):
		return []string{"brew uninstall --cask claude-code", "brew install --cask claude-code@latest"}
	case strings.Contains(p, "/node_modules/"):
		return []string{"npm install -g @anthropic-ai/claude-code@latest"}
	default:
		return []string{"claude update"}
	}
}

// claudeModelID returns the full model ID to look up, or "" for aliases
// (opus, fable, best) and custom IDs, which Claude resolves itself.
func claudeModelID(model string) string {
	id := strings.ToLower(strings.TrimSpace(model))
	id = strings.TrimSuffix(id, "[1m]")
	if !strings.HasPrefix(id, "claude-") {
		return ""
	}
	return id
}

// fileContains reports which needles occur in the file, reading it in chunks
// (Claude's native binary is ~200 MB).
func fileContains(path string, needles ...string) (map[string]bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	overlap := 0
	for _, n := range needles {
		overlap = max(overlap, len(n)-1)
	}
	found := map[string]bool{}
	buf := make([]byte, overlap+1<<20)
	keep := 0
	for {
		n, err := io.ReadFull(f, buf[keep:])
		chunk := buf[:keep+n]
		for _, s := range needles {
			if !found[s] && bytes.Contains(chunk, []byte(s)) {
				found[s] = true
			}
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return found, nil
		}
		if err != nil {
			return nil, err
		}
		keep = min(overlap, len(chunk))
		copy(buf, chunk[len(chunk)-keep:])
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
