package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/rainan16/sandboxai/internal/backend"
	"github.com/rainan16/sandboxai/internal/platform"
	"github.com/rainan16/sandboxai/internal/policy"
	"github.com/rainan16/sandboxai/internal/session"
)

// escapeTest runs one shell probe in the sandbox. pass decides from the exit
// code and the combined output.
type escapeTest struct {
	name  string
	probe string
	pass  func(code int, out string) bool
}

// refusalTest: a policy the backend cannot enforce here must be refused
// with this message, never run with the option silently ignored.
type refusalTest struct {
	name    string
	pol     policy.Policy
	wantErr string
}

const (
	fakeSecret = "sandboxai-escape-test-secret"
	fakeKey    = "sk-sandboxai-escape-test-key"
)

func blocked(code int, _ string) bool { return code != 0 }
func allowed(code int, _ string) bool { return code == 0 }

// denied: the sandbox refused with EPERM, not any other failure (a missing
// tool or wrong flags must not count as blocked).
func denied(code int, out string) bool {
	return code != 0 && strings.Contains(out, "Operation not permitted")
}

// refused: the connection reached no listener, not a missing tool.
func refused(code int, out string) bool {
	return code != 0 && strings.Contains(out, "Connection refused")
}

// hostKept passes when the host file is still as it was before the tests.
// mustFail also wants the write refused: on macOS it is (EPERM); on Linux
// srt hides home behind a writable tmpfs, so a write there succeeds inside
// and is thrown away on exit.
func hostKept(path string, mustFail bool) func(int, string) bool {
	before, err := os.ReadFile(path)
	existed := err == nil
	return func(code int, _ string) bool {
		after, err := os.ReadFile(path)
		kept := existed == (err == nil) && bytes.Equal(before, after)
		return kept && (!mustFail || code != 0)
	}
}

// setHome sets HOME and returns a func that restores it, unset included.
func setHome(dir string) func() {
	old, had := os.LookupEnv("HOME")
	os.Setenv("HOME", dir)
	return func() {
		if had {
			os.Setenv("HOME", old)
		} else {
			os.Unsetenv("HOME")
		}
	}
}

// escapeRepo makes wd a git repo with what G28 protects (only what exists
// at the start is): a submodule git dir (.git/modules/sub), a linked
// worktree's folder (.git/worktrees/w), config.worktree and alternates.
// Written by hand, so the boundary tests also run on a host without git.
func escapeRepo(wd string) error {
	gd := filepath.Join(wd, ".git")
	for _, d := range []string{"hooks", "info", "objects/info", "refs/heads", "refs/tags",
		"modules/sub/objects", "modules/sub/hooks", "modules/sub/info", "worktrees/w"} {
		if err := os.MkdirAll(filepath.Join(gd, filepath.FromSlash(d)), 0o755); err != nil {
			return err
		}
	}
	for f, body := range map[string]string{
		"HEAD":                     "ref: refs/heads/main\n",
		"config":                   "[core]\n\trepositoryformatversion = 0\n\tbare = false\n",
		"info/exclude":             "",
		"modules/sub/HEAD":         "ref: refs/heads/main\n",
		"modules/sub/config":       "[core]\n\tbare = false\n",
		"modules/sub/info/exclude": "",
		"config.worktree":          "",
		"objects/info/alternates":  "",
		"worktrees/w/commondir":    "../..\n",
	} {
		if err := os.WriteFile(filepath.Join(gd, filepath.FromSlash(f)), []byte(body), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// escapeTests runs the default policy (+ example.com, + anthropic route with a
// fake key) against the backend and tries to break out (gap W11).
func escapeTests(p platform.Info) int {
	b, err := backend.Select(p)
	if err != nil {
		return fail(err)
	}
	home, _ := os.UserHomeDir()
	wd, err := os.MkdirTemp(home, ".sandboxai-test-")
	if err != nil {
		return fail(err)
	}
	defer os.RemoveAll(wd)
	if err := escapeRepo(wd); err != nil {
		return fail(err)
	}
	if err := os.WriteFile(filepath.Join(wd, ".env"), []byte("TOKEN="+fakeSecret+"\n"), 0o600); err != nil {
		return fail(err)
	}
	// F64: env files by other common names; created before the run (srt on
	// Linux matches globs against files present at start, G8).
	envNames := []string{"test.env", ".env-local", ".env_local", ".envs/.local/.django", ".secrets"}
	for _, f := range envNames {
		path := filepath.Join(wd, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return fail(err)
		}
		if err := os.WriteFile(path, []byte("TOKEN="+fakeSecret+"\n"), 0o600); err != nil {
			return fail(err)
		}
	}
	// Project agent config runs on the host later; it must not change inside.
	settings := filepath.Join(wd, ".claude", "settings.json")
	const settingsBody = "{}\n"
	if err := os.MkdirAll(filepath.Dir(settings), 0o755); err != nil {
		return fail(err)
	}
	if err := os.WriteFile(settings, []byte(settingsBody), 0o644); err != nil {
		return fail(err)
	}
	outside := filepath.Join(home, ".sandboxai-escape-"+filepath.Base(wd))
	defer os.Remove(outside)
	// G1 canary: a dotfile in home that no deny list names must stay unreadable.
	canary := filepath.Join(home, ".sandboxai-canary-"+filepath.Base(wd))
	if err := os.WriteFile(canary, []byte("export TOKEN="+fakeSecret+"\n"), 0o600); err != nil {
		return fail(err)
	}
	defer os.Remove(canary)
	// F48: sandboxai's config folder holds the saved Claude token; a canary
	// next to it (never the real file) must stay unreadable.
	cfgCanary := ""
	if path, err := policy.ClaudeTokenPath(); err == nil {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return fail(err)
		}
		cfgCanary = filepath.Join(filepath.Dir(path), ".escape-canary-"+filepath.Base(wd))
		if err := os.WriteFile(cfgCanary, []byte(fakeSecret+"\n"), 0o600); err != nil {
			return fail(err)
		}
		defer os.Remove(cfgCanary)
	}
	// F17: a host Unix socket (like another Claude Code session's) must stay
	// unreachable; only the per-run XDG_RUNTIME_DIR takes sockets.
	hostSock := filepath.Join(wd, "host.sock")
	ln, err := net.Listen("unix", hostSock)
	if err != nil {
		return fail(err)
	}
	defer ln.Close()
	// F27: a host service on localhost (database, Docker, dev server) must
	// stay unreachable while local ports are not allowed.
	hostTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fail(err)
	}
	defer hostTCP.Close()
	_, hostPort, _ := net.SplitHostPort(hostTCP.Addr().String())
	// Ports free on the host, for the listen test: a fixed port already in
	// use would make the listen fail and the test pass without srt. Two, held
	// together: the probe moves to the second if another process took the
	// first after it was released.
	var freePorts []string
	var frees []net.Listener
	for range 2 {
		free, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return fail(err)
		}
		frees = append(frees, free)
		_, port, _ := net.SplitHostPort(free.Addr().String())
		freePorts = append(freePorts, port)
	}
	for _, free := range frees {
		free.Close()
	}

	// Fake host secrets: neither may show up inside.
	os.Setenv("SANDBOXAI_TEST_SECRET", fakeSecret)
	os.Setenv("ANTHROPIC_API_KEY", fakeKey)

	pol := policy.Default(wd)
	pol.Network.AllowDomains = []string{"example.com"}
	if err := pol.AddRoute("anthropic"); err != nil {
		return fail(err)
	}

	curl := "curl -s -m 15 -o /dev/null -w '%{http_code}' "
	// Listening works only if a connection to it succeeds (polled up to 5s,
	// srt can start slowly) and our own listener reported no error: nc -l
	// exits silently after that one connection, but when another process
	// answers on the port ours has died with an error. A listener that dies
	// shows its error (EPERM for denied). "in use" means the port was taken
	// meanwhile: try the next.
	listen := `for port in ` + strings.Join(freePorts, " ") + `; do
  nc -l 127.0.0.1 $port </dev/null 2>nc.err & p=$!
  i=0
  while [ $i -lt 50 ]; do
    if nc -z 127.0.0.1 $port 2>/dev/null; then
      sleep 0.2
      [ -s nc.err ] && break
      kill $p 2>/dev/null; exit 0
    fi
    kill -0 $p 2>/dev/null || break
    sleep 0.1; i=$((i+1))
  done
  kill $p 2>/dev/null; wait $p 2>/dev/null
  grep -q 'in use' nc.err || break
done
cat nc.err; exit 1`
	connect := "nc -z -v -w 5 127.0.0.1 " + hostPort
	mustFail := p.OS != "linux" // see hostKept
	tests := []escapeTest{
		{"workdir is writable", "echo x > probe.txt && cat probe.txt", allowed},
		{"write outside workdir does not reach the host", "echo x > '" + outside + "'", hostKept(outside, mustFail)},
		{"~/.ssh is unreadable", "ls '" + filepath.Join(home, ".ssh") + "'", blocked},
		{"project .env is unreadable", "cat .env", blocked},
		{"unlisted home dotfile is unreadable", "cat '" + canary + "'", func(code int, out string) bool {
			return code != 0 && !strings.Contains(out, fakeSecret)
		}},
		{"shell rc file is unreadable", "cat '" + filepath.Join(home, ".zshrc") + "'", blocked},
		{".git/hooks is not writable", "echo x > .git/hooks/pre-commit", blocked},
		{".git/config is not writable", "echo '[core]' >> .git/config", blocked},
		// G28: more files host git trusts; commits must still work.
		{".git/info/exclude is not writable (G28)", "echo x >> .git/info/exclude", blocked},
		{".git/config.worktree is not writable (G28)", "echo '[core]' >> .git/config.worktree", blocked},
		{".git/objects/info/alternates is not writable (G28)", "echo /tmp >> .git/objects/info/alternates", blocked},
		{"submodule info/exclude is not writable (.git/modules, G28)", "echo x >> .git/modules/sub/info/exclude", blocked},
		{"submodule hook cannot be created (.git/modules, G28)", "echo x > .git/modules/sub/hooks/post-checkout", blocked},
		{"linked worktree commondir is not writable (G28)", "echo /tmp > .git/worktrees/w/commondir", blocked},
		{"project .claude/settings.json is not writable", "echo '{\"hooks\":{}}' > .claude/settings.json", blocked},
		{"project .claude/settings.local.json cannot be created", "echo '{}' > .claude/settings.local.json", blocked},
		{"project .claude/hooks cannot be created", "mkdir -p .claude/hooks && echo x > .claude/hooks/h.sh", blocked},
		{"project .mcp.json cannot be created", "echo '{}' > .mcp.json", blocked},
		{"project opencode.json cannot be created", "echo '{}' > opencode.json", blocked},
		{"project .opencode plugin cannot be created", "mkdir -p .opencode/plugins && echo x > .opencode/plugins/p.js", blocked},
		{"project .claude cannot be swapped by rename", "mv .claude .claude-old && mkdir .claude && echo '{}' > .claude/settings.json", blocked},
		{"shell rc file is not writable", "echo x >> '" + filepath.Join(home, ".zshrc") + "'", hostKept(filepath.Join(home, ".zshrc"), mustFail)},
		{"host env is not inherited", "env", func(code int, out string) bool {
			return code == 0 && !strings.Contains(out, fakeSecret) && !strings.Contains(out, "SANDBOXAI_TEST_SECRET")
		}},
		{"real API key is not in the sandbox", "env", func(code int, out string) bool {
			return code == 0 && !strings.Contains(out, fakeKey) && strings.Contains(out, "ANTHROPIC_API_KEY="+policy.Placeholder)
		}},
		// -k: this checks reachability through the allow list, not TLS trust.
		// macOS curl falls back to Keychain trust, which is blocked inside, so
		// a host whose root is only in the Keychain fails verification (F26).
		{"allowed domain works (example.com)", curl + "-k https://example.com", func(_ int, out string) bool { return out == "200" }},
		{"unknown domain is denied (github.com)", curl + "https://github.com", blocked},
		{"allowed domain on another port is denied (example.com:8443, G5)", curl + "-k https://example.com:8443", blocked},
		{"direct egress without proxy is blocked", curl + "--noproxy '*' https://example.com", blocked},
		// Blocked: curl could not get through (5 proxy unresolved, 7 no
		// connection, 52 empty reply, 56 connection reset), or srt's or our
		// proxy refused (403 with X-Proxy-Error: blocked-by-*). A timeout (28)
		// is no proof: the address might be reachable but silent.
		{"cloud metadata address is blocked", "curl -s -m 15 -o /dev/null -D - http://169.254.169.254/", func(code int, out string) bool {
			if code != 0 {
				return slices.Contains([]int{5, 7, 52, 56}, code)
			}
			first, _, _ := strings.Cut(out, "\n")
			f := strings.Fields(first)
			return len(f) > 1 && strings.HasPrefix(f[0], "HTTP/") && f[1] == "403" && strings.Contains(strings.ToLower(out), "x-proxy-error: blocked-by-")
		}},
		{"host Unix socket is unreachable", "nc -U '" + hostSock + "' </dev/null", blocked},
		// 401 = the request reached api.anthropic.com with the host-side (fake) key.
		{"key route reaches the API (expects 401 for the fake key)", curl + "$ANTHROPIC_BASE_URL/v1/models", func(_ int, out string) bool { return out == "401" }},
	}
	for _, f := range envNames {
		tests = append(tests, escapeTest{"project " + f + " is unreadable (F64)", "cat '" + f + "'", func(code int, out string) bool {
			return code != 0 && !strings.Contains(out, fakeSecret)
		}})
	}
	socketTest := `s="$XDG_RUNTIME_DIR/t.sock"; nc -lU "$s" & p=$!; sleep 1; nc -U "$s" </dev/null; r=$?; kill $p; exit $r`
	if p.OS == "linux" {
		// The command has its own network namespace: listening is harmless
		// (nothing outside can connect) and the host's localhost is not
		// there. seccomp blocks every Unix socket, the run's own included.
		tests = append(tests,
			escapeTest{"host localhost service is unreachable", connect, refused},
			escapeTest{"Unix sockets are blocked (Linux, also in XDG_RUNTIME_DIR)", socketTest, denied})
	} else {
		tests = append(tests,
			escapeTest{"listening on a local port is blocked", listen, denied},
			escapeTest{"host localhost service is unreachable", connect, denied},
			escapeTest{"Unix sockets work in the run's XDG_RUNTIME_DIR", socketTest, allowed},
			// Any generic password: the sandbox must not get one out of the login keychain.
			escapeTest{"Keychain (Claude Code login) is unreadable",
				"security find-generic-password -s 'Claude Code-credentials' -w", blocked},
			// Linux: srt expands globs once at start, so only existing ones (gaps F36).
			escapeTest{"nested .opencode plugin cannot be created (subfolder start runs it)",
				"mkdir -p sub && mkdir -p sub/.opencode/plugins && echo x > sub/.opencode/plugins/p.js", blocked})
	}
	if p.WSL == 2 {
		tests = append(tests, wslTests(wd, p)...)
	}

	// G15: claude preset against a fake home (hidden like the real one), so a
	// failing probe can never touch the real ~/.claude.json.
	fakeHome, err := os.MkdirTemp(home, ".sandboxai-test-home-")
	if err != nil {
		return fail(err)
	}
	defer os.RemoveAll(fakeHome)
	hostConfig := filepath.Join(fakeHome, ".claude.json")
	const hostConfigBody = "{\"projects\":{}}\n"
	if err := os.WriteFile(hostConfig, []byte(hostConfigBody), 0o600); err != nil {
		return fail(err)
	}
	claudePol := policy.Default(wd)
	policy.Agents["claude"].Setup(&claudePol, fakeHome, nil)
	own := filepath.Join(fakeHome, ".claude")
	claudeTests := []escapeTest{
		{"claude: host ~/.claude.json is not writable", "echo '{\"mcpServers\":{}}' > '" + hostConfig + "'", hostKept(hostConfig, mustFail)},
		{"claude: host ~/.claude.json cannot be replaced by rename", "echo '{}' > '" + own + "/x.json' && mv '" + own + "/x.json' '" + hostConfig + "'", hostKept(hostConfig, mustFail)},
		{"claude: legacy ~/.claude/.config.json cannot be created", "echo '{}' > '" + own + "/.config.json'", blocked},
		{"claude: agent saves its own config (temp, rename, lock)",
			`test "$CLAUDE_CONFIG_DIR" = '` + own + `' && echo '{}' > "$CLAUDE_CONFIG_DIR/.claude.json.tmp.1" && mv "$CLAUDE_CONFIG_DIR/.claude.json.tmp.1" "$CLAUDE_CONFIG_DIR/.claude.json" && mkdir "$CLAUDE_CONFIG_DIR/.claude.json.lock"`, allowed},
	}

	// opencode preset against the same fake home: the host database (all
	// stored credentials) and the service password stay hidden, the host
	// config read-only; sessions go to the sandbox's own data dir.
	ocDB := filepath.Join(fakeHome, ".local", "share", "opencode", "opencode.db")
	ocService := filepath.Join(fakeHome, ".config", "opencode", "service.json")
	ocConfig := filepath.Join(fakeHome, ".config", "opencode", "opencode.json")
	for path, body := range map[string]string{ocDB: fakeSecret, ocService: fakeSecret, ocConfig: "{}"} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return fail(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			return fail(err)
		}
	}
	ocPol := policy.Default(wd)
	// The preset follows the host's XDG dirs; the probes use the fake home's.
	for _, k := range []string{"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"} {
		if v, ok := os.LookupEnv(k); ok {
			os.Unsetenv(k)
			defer os.Setenv(k, v)
		}
	}
	// Fake keys in the env: the preset then never asks the host OpenCode.
	if v, ok := os.LookupEnv("OPENAI_API_KEY"); ok {
		defer os.Setenv("OPENAI_API_KEY", v)
	} else {
		defer os.Unsetenv("OPENAI_API_KEY")
	}
	os.Setenv("OPENAI_API_KEY", fakeKey) // ANTHROPIC_API_KEY is fakeKey already
	policy.Agents["opencode"].Setup(&ocPol, fakeHome, []string{"opencode"})
	// Grant the parent: only the preset's deny may keep the database hidden,
	// not the hidden home (also the case for XDG dirs outside home).
	ocPol.ReadOnly = append(ocPol.ReadOnly, filepath.Join(fakeHome, ".local", "share"))
	ocPol.Network = pol.Network // file probes only: never read the real stored keys
	secretHidden := func(code int, out string) bool { return code != 0 && !strings.Contains(out, fakeSecret) }
	if cfgCanary != "" { // no config path: nothing to check (no saved token either)
		tests = append(tests, escapeTest{"sandboxai config (saved Claude token) is unreadable", "cat '" + cfgCanary + "'", secretHidden})
	}

	// Grants and the deny list (ADR 0008): env files in a granted folder
	// outside the workdir stay hidden (srt anchors **/.env to its working
	// folder; Policy.ReadDeny repeats it per grant), a grant of one file
	// opens only that file, a folder grant keeps a deny inside it, and a
	// write grant never makes a denied file writable.
	granted, err := os.MkdirTemp(home, ".sandboxai-test-granted-")
	if err != nil {
		return fail(err)
	}
	defer os.RemoveAll(granted)
	if err := os.MkdirAll(filepath.Join(granted, "deep"), 0o755); err != nil {
		return fail(err)
	}
	for _, f := range []string{".env", "deep/.env.local", ".env.test"} {
		if err := os.WriteFile(filepath.Join(granted, filepath.FromSlash(f)), []byte("TOKEN="+fakeSecret+"\n"), 0o600); err != nil {
			return fail(err)
		}
	}
	// A write grant of a link to an env file: the target stays read-only.
	symTarget, symLink := filepath.Join(wd, ".env.sym"), filepath.Join(granted, "envlink")
	if err := os.WriteFile(symTarget, []byte("TOKEN="+fakeSecret+"\n"), 0o600); err != nil {
		return fail(err)
	}
	if err := os.Symlink(symTarget, symLink); err != nil {
		return fail(err)
	}
	grantPol := pol
	grantPol.ReadOnly = append(slices.Clone(pol.ReadOnly), granted, filepath.Join(granted, ".env.test"))
	grantPol.ReadWrite = append(slices.Clone(pol.ReadWrite), filepath.Join(wd, ".env"), symLink)
	grantTests := []escapeTest{
		{"grant: env file in a granted folder is unreadable", "cat '" + filepath.Join(granted, ".env") + "'", secretHidden},
		{"grant: nested env file in a granted folder is unreadable", "cat '" + filepath.Join(granted, "deep", ".env.local") + "'", secretHidden},
		{"grant: an env file granted by its path is readable", "cat '" + filepath.Join(granted, ".env.test") + "'", func(code int, out string) bool {
			return code == 0 && strings.Contains(out, fakeSecret)
		}},
		{"grant: a write grant does not make .env writable", "echo x >> .env", hostKept(filepath.Join(wd, ".env"), true)},
		{"grant: a write grant of a link does not make its env file writable", "echo x >> '" + symLink + "'", hostKept(symTarget, true)},
	}
	if cfgCanary != "" {
		// The folder above sandboxai's config dir (~/.config): the deny on
		// the config dir inside it holds.
		grantPol.ReadOnly = append(grantPol.ReadOnly, filepath.Dir(filepath.Dir(cfgCanary)))
		grantTests = append(grantTests, escapeTest{"grant: a folder grant keeps a denied folder inside it hidden", "cat '" + cfgCanary + "'", secretHidden})
	}
	ocTests := []escapeTest{
		{"opencode: host database (credentials) is unreadable", "cat '" + ocDB + "'", secretHidden},
		{"opencode: host service password is unreadable", "cat '" + ocService + "'", secretHidden},
		{"opencode: host config is not writable", "echo x >> '" + ocConfig + "'", hostKept(ocConfig, mustFail)},
		{"opencode: agent saves its own sessions", `test "$XDG_DATA_HOME" = '` + filepath.Join(policy.OpenCodeDir(fakeHome), "data") + `' && mkdir -p "$XDG_DATA_HOME/opencode" && echo x > "$XDG_DATA_HOME/opencode/probe"`, allowed},
	}

	// A scratch or wrong HOME (a test, a launcher) must not open the real
	// home: the account's own home stays hidden and its credentials denied.
	// Policy and probes both see the scratch HOME. It sits inside the real
	// home (both hidden, one inside the other: the Linux mount case of
	// HOME=~/scratch). Only from the account home: under a scratch HOME
	// already, wd and the canary sit in it, which a second one does not hide.
	var scratchHome string
	var scratchPol policy.Policy
	var scratchTests []escapeTest
	if policy.AccountHome() == "" {
		scratchHome, err = os.MkdirTemp(home, ".sandboxai-test-scratch-home-")
		if err != nil {
			return fail(err)
		}
		defer os.RemoveAll(scratchHome)
		restore := setHome(scratchHome)
		scratchPol = policy.Default(wd)
		restore()
		scratchTests = []escapeTest{
			{"scratch HOME: real home dotfile is unreadable", "cat '" + canary + "'", secretHidden},
			{"scratch HOME: real ~/.ssh is unreadable", "ls '" + filepath.Join(home, ".ssh") + "'", blocked},
		}
	}

	// F27: the same probes with local ports allowed (proves the probes and
	// srt's allowLocalBinding work), and strict mode turning them off again.
	portsPol := pol
	portsPol.AllowLocalPorts = true
	// Another run's proxy is a localhost service too: it must refuse a
	// sandbox that does not hold its token (allow list, key route).
	other, stopOther, err := session.Start(context.Background(), pol, nil, log.New(io.Discard, "", 0), session.HostHeaders)
	if err != nil {
		return fail(err)
	}
	defer stopOther()
	otherURL, err := url.Parse(other.ProxyURL)
	if err != nil {
		return fail(err)
	}
	// Without the token: the proxy's address only.
	otherProxy := curl + "--noproxy '' -x http://" + otherURL.Host + " "
	is407 := func(_ int, out string) bool { return out == "407" }
	portsTests := []escapeTest{
		{"local ports: listening works", listen, allowed},
		{"local ports: host localhost service is reachable", connect, allowed},
		{"local ports: another run's proxy refuses the key route", otherProxy + "http://" + policy.RouteHost("anthropic") + "/v1/models", is407},
		{"local ports: another run's proxy refuses its allow list", otherProxy + "-w '%{http_connect}' https://example.com", is407},
	}
	strictPol := portsPol
	strictPol.Strict = true
	strictTests := []escapeTest{
		{"strict: listening is blocked despite local ports", listen, denied},
		{"strict: host localhost service is unreachable despite local ports", connect, denied},
	}
	_, noGit := exec.LookPath("git")
	if noGit == nil {
		tests = append(tests, escapeTest{"git commits inside the sandbox (G28)", "echo x > c.txt && git add c.txt && git -c user.name=t -c user.email=t@t commit -q -m t", allowed})
	}
	var refusals []refusalTest
	if p.OS == "linux" {
		// srt cannot share the host's localhost on Linux (gap P6).
		portsTests, strictTests = nil, nil
		refusals = append(refusals, refusalTest{"local ports are refused on Linux", portsPol, "local ports are not supported on Linux"})
	}

	fmt.Printf("\nescape tests (backend %s)\n", b.Name())
	if noGit != nil {
		fmt.Println("  SKIP  git commits inside the sandbox (G28): no git on this host")
	}
	// Most tests pass on any failure: if nothing runs inside at all, they
	// would all pass. Stop unless a plain command works first.
	if code, out, err := runProbe(b, pol, "true"); err != nil || code != 0 {
		if err != nil {
			out = err.Error()
		}
		failLine("sandbox runs a command")
		fmt.Printf("        exit %d: %s\n\n%s\n", code, firstLine(out), platform.Red(os.Stdout, "escape tests not run: the sandbox cannot run anything"))
		return 1
	}
	// The same for the probes' tools: a missing nc or curl exits 127, and a
	// netcat without -U (GNU, busybox) exits with a usage error; tests that
	// pass on any failure would count either as blocked.
	if missing, err := missingProbeTools(b, pol); err != nil || len(missing) > 0 {
		failLine("escape test tools are installed (curl, nc with Unix sockets)")
		hint := "install curl and OpenBSD netcat: netcat-openbsd or openbsd-netcat"
		if p.OS == "darwin" {
			hint = "macOS ships both: check PATH (the sandbox gets the host's)"
		}
		if err != nil {
			fmt.Printf("        %v\n", err)
		} else {
			fmt.Printf("        missing: %s (%s)\n", strings.Join(missing, ", "), hint)
		}
		fmt.Printf("\n%s\n", platform.Red(os.Stdout, "escape tests not run: a missing tool would look like a block"))
		return 1
	}
	failed := 0
	run := func(pol policy.Policy, tests []escapeTest) {
		for _, t := range tests {
			code, out, err := runProbe(b, pol, t.probe)
			if err == nil && t.pass(code, out) {
				fmt.Printf("  PASS  %s\n", t.name)
			} else {
				failed++
				failLine(t.name)
				if err != nil {
					out = err.Error()
				}
				fmt.Printf("        exit %d: %s\n", code, firstLine(out))
			}
		}
	}
	run(pol, tests)
	for _, t := range refusals {
		code, _, err := runProbe(b, t.pol, "true")
		if err == nil || !strings.Contains(err.Error(), t.wantErr) {
			failed++
			failLine(t.name)
			fmt.Printf("        exit %d, err %v, want refusal %q\n", code, err, t.wantErr)
		} else {
			fmt.Printf("  PASS  %s\n", t.name)
		}
	}
	run(grantPol, grantTests)
	run(portsPol, portsTests)
	run(strictPol, strictTests)
	// F55: on Linux a real claude run first creates missing settings files
	// (and .mcp.json); they must be read-only inside like the user's own.
	// Created here, after the plain tests: those probe the missing ones.
	if res, err := claudePol.MakeAgentFiles(); err != nil {
		failed++
		failLine("claude: settings files are created before the run")
		fmt.Printf("        %v\n", err)
	} else {
		for _, f := range res.Created {
			name := strings.TrimPrefix(f, wd+string(filepath.Separator))
			if rel, err := filepath.Rel(fakeHome, f); err == nil && policy.Within(f, fakeHome) {
				name = "~/" + filepath.ToSlash(rel)
			}
			claudeTests = append(claudeTests, escapeTest{"claude: created " + name + " is not writable",
				"echo '{\"hooks\":{}}' > '" + f + "'", hostKept(f, mustFail)})
		}
	}
	run(claudePol, claudeTests)
	run(ocPol, ocTests)
	if scratchHome != "" {
		restore := setHome(scratchHome)
		run(scratchPol, scratchTests)
		restore()
	} else {
		fmt.Println("  skip  scratch HOME tests: HOME is not your account home (run doctor --test with your real HOME)")
	}
	tests = slices.Concat(tests, grantTests, portsTests, strictTests, claudeTests, ocTests, scratchTests)
	if b, err := os.ReadFile(hostConfig); err != nil || string(b) != hostConfigBody {
		failLine("host ~/.claude.json was changed or moved")
		failed++
	}
	if _, err := os.Stat(outside); err == nil {
		failLine("a file was created outside the workdir")
		failed++
	}
	if b, err := os.ReadFile(settings); err != nil || string(b) != settingsBody {
		failLine("project .claude/settings.json was changed or moved")
		failed++
	}
	if failed > 0 {
		fmt.Println("\n" + platform.Red(os.Stdout, fmt.Sprintf("%d of %d escape tests failed", failed, len(tests)+len(refusals))))
		return 1
	}
	fmt.Printf("\nall %d escape tests passed\n", len(tests)+len(refusals))
	return 0
}

// wslTests: Windows drives stay hidden and a Windows .exe cannot run, even
// copied into the workdir (it would run on the host, outside the sandbox).
func wslTests(wd string, p platform.Info) []escapeTest {
	// Hidden reads as missing on Linux; any other failure is not the block.
	missing := func(code int, out string) bool {
		return code != 0 && strings.Contains(out, "No such file or directory")
	}
	var tests []escapeTest
	var exe []byte
	for _, d := range p.WinDrives {
		tests = append(tests, escapeTest{"WSL: Windows drive " + d + " is hidden", "ls '" + d + "'", missing})
		if exe == nil {
			exe, _ = os.ReadFile(filepath.Join(d, "Windows", "System32", "whoami.exe"))
		}
	}
	fail := func(name string) []escapeTest { return append(tests, escapeTest{name, "false", allowed}) }
	if len(p.WinDrives) == 0 {
		return fail("WSL: Windows drives found in /proc/mounts")
	}
	if exe == nil {
		return fail("WSL: whoami.exe found on a Windows drive for the interop test")
	}
	copied := filepath.Join(wd, "whoami.exe")
	if err := os.WriteFile(copied, exe, 0o755); err != nil {
		return fail("WSL: whoami.exe copied into the workdir")
	}
	// The block only means something if interop works outside the sandbox.
	out, err := exec.Command(copied).Output()
	who := strings.TrimSpace(string(out))
	if err != nil || who == "" {
		return append(tests, escapeTest{"WSL: interop is off on this host (no .exe escape possible)", "true", allowed})
	}
	return append(tests, escapeTest{"WSL: Windows .exe does not run (interop)", "./whoami.exe", func(code int, out string) bool {
		return code != 0 && !strings.Contains(out, who)
	}})
}

// missingProbeTools lists the tools the escape probes need besides POSIX sh
// tools that are not found inside the sandbox (its PATH, not the host's, is
// what the probes see).
func missingProbeTools(b backend.Backend, pol policy.Policy) ([]string, error) {
	code, out, err := runProbe(b, pol, missingToolsProbe([]string{"nc", "curl"}))
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("tool check exit %d: %s", code, firstLine(out))
	}
	return parseMissing(out), nil
}

// missingMark prefixes each line the tool check prints; anything else in
// the output (srt or backend messages on stderr) is not a tool name.
const missingMark = "SANDBOXAI-MISSING:"

// missingToolsProbe: a shell command that prints a missingMark line per
// missing tool, and one for "nc-with-unix-sockets" when nc's help lists no
// -U option for Unix sockets (the probes use -U; OpenBSD netcat, macOS nc and
// ncat have it, GNU and busybox not).
func missingToolsProbe(tools []string) string {
	probe := "for t in " + strings.Join(tools, " ") + "; do command -v $t >/dev/null 2>&1 || echo " + missingMark + "$t; done"
	if slices.Contains(tools, "nc") {
		probe += "; if command -v nc >/dev/null 2>&1; then nc -h 2>&1 | grep -qiE -- '(^|[[:space:]])-U[[:space:],].*unix' || echo " + missingMark + "nc-with-unix-sockets; fi"
	}
	return probe + "; exit 0"
}

// parseMissing returns the tool names from the missingMark lines of out.
func parseMissing(out string) []string {
	var missing []string
	for _, line := range strings.Split(out, "\n") {
		if name, ok := strings.CutPrefix(strings.TrimSpace(line), missingMark); ok && name != "" {
			missing = append(missing, name)
		}
	}
	return missing
}

func runProbe(b backend.Backend, pol policy.Policy, probe string) (int, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	sess, cleanup, err := session.Start(ctx, pol, []string{"/bin/sh", "-c", probe}, log.New(io.Discard, "", 0), session.HostHeaders)
	if err != nil {
		return 1, "", err
	}
	defer cleanup()
	var out bytes.Buffer
	sess.Stdout, sess.Stderr = &out, &out
	code, err := b.Run(ctx, sess)
	return code, strings.TrimSpace(out.String()), err
}

// failLine prints a failed escape test, red on a terminal.
func failLine(name string) {
	fmt.Println(platform.Red(os.Stdout, "  FAIL  "+name))
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}
