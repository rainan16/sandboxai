package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/rainan16/sandboxai/internal/policy"
	"github.com/rainan16/sandboxai/internal/session"
)

// cmdLogin saves a one-year Claude token (`sandboxai login claude`) or
// deletes it (`sandboxai logout claude`), so long runs do not depend on the
// host login, which only Claude Code on the host renews (gaps F48).
func cmdLogin(name string, args []string) int {
	args, code, stop := parseArgs(name, args)
	if stop {
		return code
	}
	if len(args) != 1 || args[0] != "claude" {
		fmt.Fprintf(os.Stderr, "usage: sandboxai %s claude\n", name)
		return 2
	}
	if name == "logout" {
		removed, err := session.DeleteClaudeToken()
		if err != nil {
			return fail(err)
		}
		if !removed {
			fmt.Println("no saved Claude token")
			return 0
		}
		fmt.Println("saved Claude token deleted (the token itself stays valid until it expires)")
		return 0
	}
	tok, err := claudeSetupToken()
	if err != nil {
		return fail(err)
	}
	t := session.SavedClaudeToken{Token: tok, Created: time.Now().UTC()}
	if err := session.SaveClaudeToken(t); err != nil {
		return fail(err)
	}
	path, _ := policy.ClaudeTokenPath()
	fmt.Printf("sandboxai: token saved in %s (the sandbox cannot read it); `sandboxai run claude` uses it until about %s\n",
		path, t.Expires().Local().Format("2006-01-02"))
	if k := policy.ClaudeCredential(); k != policy.ClaudeSavedToken {
		fmt.Printf("sandboxai: note: %s is set on this host and comes first\n", k)
	}
	return 0
}

// claudeSetupToken runs `claude setup-token` on the host and returns the
// token it prints. The user starts it (unlike a refresh behind their back,
// F47), with the terminal attached for the browser sign-in and code prompt.
// It runs in an empty folder, so no project settings or hooks load; a binary
// the sandbox could have planted is refused. The token is hidden on screen.
// If the output holds none (its format is not documented), the user pastes it.
func claudeSetupToken() (string, error) {
	bin, err := exec.LookPath("claude")
	if err != nil {
		return "", errors.New("claude is not in PATH: install Claude Code on the host first")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	// Every folder a sandbox could write: as in doctor, with the saved write
	// grants, plus the claude preset's own ~/.claude.
	cwd, _ := os.Getwd()
	var grants []string
	if path, err := policy.ConfigPath(); err == nil {
		if cfg, err := policy.LoadConfig(path); err == nil {
			grants = cfg.AllowWrite
		}
	}
	writable := append(policy.SandboxWritable(cwd, grants, home), filepath.Join(home, ".claude"))
	hostBin, ok := policy.HostRunnable(bin, writable)
	if !ok {
		return "", fmt.Errorf("%s is in a folder a sandbox can write: not run on the host; run `claude setup-token` yourself and export CLAUDE_CODE_OAUTH_TOKEN", bin)
	}
	dir, err := os.MkdirTemp("", "sandboxai-login-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	var out bytes.Buffer
	cmd := exec.Command(hostBin, "setup-token")
	cmd.Dir, cmd.Stdin, cmd.Stderr = dir, os.Stdin, os.Stderr
	screen := &maskWriter{w: os.Stdout}
	cmd.Stdout = io.MultiWriter(&out, screen)
	err = cmd.Run()
	screen.Flush()
	if err != nil {
		return "", fmt.Errorf("claude setup-token: %w", err)
	}
	if tok := session.FindSetupToken(out.Bytes()); tok != "" {
		return tok, nil
	}
	fmt.Fprint(os.Stderr, "sandboxai: no token found in the output of claude setup-token; paste it here (hidden): ")
	tok := readHidden()
	fmt.Fprintln(os.Stderr)
	if t := session.FindSetupToken([]byte(tok)); t != "" {
		return t, nil
	}
	return "", errors.New("that is not a Claude token (sk-ant-oat01-...); nothing saved")
}

// maskWriter hides tokens in what reaches the terminal. A token can arrive
// in pieces, so a trailing run that may still become one is held back until
// the next write (or Flush); prompts without a newline still show at once.
type maskWriter struct {
	w    io.Writer
	held []byte
}

func (m *maskWriter) Write(p []byte) (int, error) {
	data := append(m.held, p...)
	keep := session.SetupTokenTail(data)
	m.held = append([]byte(nil), data[len(data)-keep:]...)
	if _, err := m.w.Write(session.MaskSetupToken(data[:len(data)-keep])); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Flush writes what is held back.
func (m *maskWriter) Flush() {
	_, _ = m.w.Write(session.MaskSetupToken(m.held))
	m.held = nil
}

// readHidden reads one line from the terminal without echo (stty, so Unix
// only; elsewhere the input shows).
func readHidden() string {
	off := exec.Command("stty", "-echo")
	off.Stdin = os.Stdin
	if off.Run() == nil {
		echoOn := func() {
			on := exec.Command("stty", "echo")
			on.Stdin = os.Stdin
			_ = on.Run()
		}
		defer echoOn()
		// Ctrl-C at the prompt: turn echo back on before exiting.
		sigs := make(chan os.Signal, 1)
		signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
		defer signal.Stop(sigs)
		go func() {
			if _, ok := <-sigs; ok {
				echoOn()
				fmt.Fprintln(os.Stderr)
				os.Exit(130)
			}
		}()
	}
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimSpace(line)
}
