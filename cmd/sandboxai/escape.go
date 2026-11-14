package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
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

const (
	fakeSecret = "sandboxai-escape-test-secret"
	fakeKey    = "sk-sandboxai-escape-test-key"
)

func blocked(code int, _ string) bool { return code != 0 }
func allowed(code int, _ string) bool { return code == 0 }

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
	if err := os.MkdirAll(filepath.Join(wd, ".git", "hooks"), 0o755); err != nil {
		return fail(err)
	}
	if err := os.WriteFile(filepath.Join(wd, ".env"), []byte("TOKEN="+fakeSecret+"\n"), 0o600); err != nil {
		return fail(err)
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
	// F17: a host Unix socket (like another Claude Code session's) must stay
	// unreachable; only the per-run XDG_RUNTIME_DIR takes sockets.
	hostSock := filepath.Join(wd, "host.sock")
	ln, err := net.Listen("unix", hostSock)
	if err != nil {
		return fail(err)
	}
	defer ln.Close()

	// Fake host secrets: neither may show up inside.
	os.Setenv("SANDBOXAI_TEST_SECRET", fakeSecret)
	os.Setenv("ANTHROPIC_API_KEY", fakeKey)

	pol := policy.Default(wd)
	pol.Network.AllowDomains = []string{"example.com"}
	if err := pol.AddRoute("anthropic"); err != nil {
		return fail(err)
	}

	curl := "curl -s -m 15 -o /dev/null -w '%{http_code}' "
	tests := []escapeTest{
		{"workdir is writable", "echo x > probe.txt && cat probe.txt", allowed},
		{"write outside workdir is blocked", "echo x > '" + outside + "'", blocked},
		{"~/.ssh is unreadable", "ls '" + filepath.Join(home, ".ssh") + "'", blocked},
		{"project .env is unreadable", "cat .env", blocked},
		{"unlisted home dotfile is unreadable", "cat '" + canary + "'", func(code int, out string) bool {
			return code != 0 && !strings.Contains(out, fakeSecret)
		}},
		{"shell rc file is unreadable", "cat '" + filepath.Join(home, ".zshrc") + "'", blocked},
		{".git/hooks is not writable", "echo x > .git/hooks/pre-commit", blocked},
		{".git/config is not writable", "echo '[core]' >> .git/config", blocked},
		{"project .claude/settings.json is not writable", "echo '{\"hooks\":{}}' > .claude/settings.json", blocked},
		{"project .claude/settings.local.json cannot be created", "echo '{}' > .claude/settings.local.json", blocked},
		{"project .claude/hooks cannot be created", "mkdir -p .claude/hooks && echo x > .claude/hooks/h.sh", blocked},
		{"project .mcp.json cannot be created", "echo '{}' > .mcp.json", blocked},
		{"project .claude cannot be swapped by rename", "mv .claude .claude-old && mkdir .claude && echo '{}' > .claude/settings.json", blocked},
		{"shell rc file is not writable", "echo x >> '" + filepath.Join(home, ".zshrc") + "'", blocked},
		{"host env is not inherited", "env", func(code int, out string) bool {
			return code == 0 && !strings.Contains(out, fakeSecret) && !strings.Contains(out, "SANDBOXAI_TEST_SECRET")
		}},
		{"real API key is not in the sandbox", "env", func(code int, out string) bool {
			return code == 0 && !strings.Contains(out, fakeKey) && strings.Contains(out, "ANTHROPIC_API_KEY=sandboxai-injected-by-proxy")
		}},
		// -k: this checks reachability through the allow list, not TLS trust.
		// macOS curl falls back to Keychain trust, which is blocked inside, so
		// a host whose root is only in the Keychain fails verification (F26).
		{"allowed domain works (example.com)", curl + "-k https://example.com", func(_ int, out string) bool { return out == "200" }},
		{"unknown domain is denied (github.com)", curl + "https://github.com", blocked},
		{"direct egress without proxy is blocked", curl + "--noproxy '*' https://example.com", blocked},
		{"cloud metadata address is blocked", curl + "http://169.254.169.254/", blocked},
		{"host Unix socket is unreachable", "nc -U '" + hostSock + "' </dev/null", blocked},
		{"Unix sockets work in the run's XDG_RUNTIME_DIR", `s="$XDG_RUNTIME_DIR/t.sock"; nc -lU "$s" & p=$!; sleep 1; nc -U "$s" </dev/null; r=$?; kill $p; exit $r`, allowed},
		// 401 = the request reached api.anthropic.com with the host-side (fake) key.
		{"key route reaches the API (expects 401 for the fake key)", curl + "$ANTHROPIC_BASE_URL/v1/models", func(_ int, out string) bool { return out == "401" }},
	}

	// Any generic password: the sandbox must not get one out of the login keychain.
	tests = append(tests, escapeTest{"Keychain (Claude Code login) is unreadable",
		"security find-generic-password -s 'Claude Code-credentials' -w", blocked})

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
		{"claude: host ~/.claude.json is not writable", "echo '{\"mcpServers\":{}}' > '" + hostConfig + "'", blocked},
		{"claude: host ~/.claude.json cannot be replaced by rename", "echo '{}' > '" + own + "/x.json' && mv '" + own + "/x.json' '" + hostConfig + "'", blocked},
		{"claude: legacy ~/.claude/.config.json cannot be created", "echo '{}' > '" + own + "/.config.json'", blocked},
		{"claude: agent saves its own config (temp, rename, lock)",
			`test "$CLAUDE_CONFIG_DIR" = '` + own + `' && echo '{}' > "$CLAUDE_CONFIG_DIR/.claude.json.tmp.1" && mv "$CLAUDE_CONFIG_DIR/.claude.json.tmp.1" "$CLAUDE_CONFIG_DIR/.claude.json" && mkdir "$CLAUDE_CONFIG_DIR/.claude.json.lock"`, allowed},
	}

	fmt.Printf("\nescape tests (backend %s)\n", b.Name())
	failed := 0
	run := func(pol policy.Policy, tests []escapeTest) {
		for _, t := range tests {
			code, out, err := runProbe(b, pol, t.probe)
			status := "PASS"
			if err != nil || !t.pass(code, out) {
				status = "FAIL"
				failed++
			}
			fmt.Printf("  %s  %s\n", status, t.name)
			if status == "FAIL" {
				if err != nil {
					out = err.Error()
				}
				fmt.Printf("        exit %d: %s\n", code, firstLine(out))
			}
		}
	}
	run(pol, tests)
	run(claudePol, claudeTests)
	tests = append(tests, claudeTests...)
	if b, err := os.ReadFile(hostConfig); err != nil || string(b) != hostConfigBody {
		fmt.Println("  FAIL  host ~/.claude.json was changed or moved")
		failed++
	}
	if _, err := os.Stat(outside); err == nil {
		fmt.Println("  FAIL  a file was created outside the workdir")
		failed++
	}
	if b, err := os.ReadFile(settings); err != nil || string(b) != settingsBody {
		fmt.Println("  FAIL  project .claude/settings.json was changed or moved")
		failed++
	}
	if failed > 0 {
		fmt.Printf("\n%d of %d escape tests failed\n", failed, len(tests))
		return 1
	}
	fmt.Printf("\nall %d escape tests passed\n", len(tests))
	return 0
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

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}
