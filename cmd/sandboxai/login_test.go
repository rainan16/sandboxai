package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rainan16/sandboxai/internal/policy"
	"github.com/rainan16/sandboxai/internal/session"
)

var fakeSetupToken = "sk-ant-oat01-" + strings.Repeat("aB3_-", 19)

// fakeClaude puts a `claude` in PATH whose setup-token prints out (and records
// the folder it ran in).
func fakeClaude(t *testing.T, out string) (ranIn string) {
	t.Helper()
	bin := t.TempDir()
	ranIn = filepath.Join(bin, "cwd")
	script := "#!/bin/sh\n[ \"$1\" = setup-token ] || exit 3\npwd > '" + ranIn + "'\nprintf '%s\\n' '" + out + "'\n"
	if err := os.WriteFile(filepath.Join(bin, "claude"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return ranIn
}

func TestLoginClaude(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("needs /bin/sh")
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "")
	ranIn := fakeClaude(t, " ✓ Long-lived authentication token created successfully!\n\n Your OAuth token (valid for 1 year):\n\n "+fakeSetupToken)

	if code := cmdLogin("login", []string{"claude"}); code != 0 {
		t.Fatalf("login exit %d", code)
	}
	tok, err := session.LoadClaudeToken()
	if err != nil || tok.Token != fakeSetupToken {
		t.Fatalf("saved %+v %v", tok, err)
	}
	if policy.ClaudeCredential() != policy.ClaudeSavedToken {
		t.Fatal("run does not pick up the saved token")
	}
	// claude ran in an empty temp folder (no project settings or hooks), now removed.
	dir, _ := os.ReadFile(ranIn)
	if d := strings.TrimSpace(string(dir)); !strings.Contains(d, "sandboxai-login-") {
		t.Fatalf("claude ran in %q", d)
	} else if _, err := os.Stat(d); err == nil {
		t.Fatalf("temp folder %s left behind", d)
	}

	if code := cmdLogin("logout", []string{"claude"}); code != 0 {
		t.Fatalf("logout exit %d", code)
	}
	if _, err := session.LoadClaudeToken(); err == nil {
		t.Fatal("token still saved after logout")
	}
	if code := cmdLogin("login", []string{"codex"}); code != 2 {
		t.Fatalf("login codex exit %d, want 2 (usage)", code)
	}
}

// No token in the output (format changed): the user pastes it instead.
func TestLoginClaudePasteFallback(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("needs /bin/sh")
	}
	t.Setenv("HOME", t.TempDir())
	fakeClaude(t, "token created (new format)")
	for name, tc := range map[string]struct {
		input string
		code  int
	}{
		"pasted":     {fakeSetupToken + "\n", 0},
		"not pasted": {"\n", 1},
	} {
		t.Run(name, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			w.WriteString(tc.input)
			w.Close()
			old := os.Stdin
			os.Stdin = r
			defer func() { os.Stdin = old }()
			session.DeleteClaudeToken()
			if code := cmdLogin("login", []string{"claude"}); code != tc.code {
				t.Fatalf("exit %d, want %d", code, tc.code)
			}
			_, err = session.LoadClaudeToken()
			if (err == nil) != (tc.code == 0) {
				t.Fatalf("saved token: err = %v", err)
			}
		})
	}
}

// A claude the sandbox could have planted (here: in the workdir) is not run.
func TestLoginClaudeRefusesWritableBinary(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, "claude"), []byte("#!/bin/sh\necho "+fakeSetupToken+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", work+string(os.PathListSeparator)+os.Getenv("PATH"))
	old, _ := os.Getwd()
	if err := os.Chdir(work); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(old)
	if code := cmdLogin("login", []string{"claude"}); code == 0 {
		t.Fatal("ran a claude from a sandbox-writable folder")
	}
	if _, err := session.LoadClaudeToken(); err == nil {
		t.Fatal("token saved")
	}
}

// The token is hidden on screen even when it arrives in pieces; prompts
// without a newline still show at once.
func TestMaskWriter(t *testing.T) {
	var screen strings.Builder
	m := &maskWriter{w: &screen}
	m.Write([]byte(" Paste code here if prompted >"))
	if screen.String() != " Paste code here if prompted >" {
		t.Fatalf("prompt held back: %q", screen.String())
	}
	out := " Your OAuth token (valid for 1 year):\n\n " + fakeSetupToken + "\n\n Store this token securely.\n"
	for _, cut := range []int{50, 52, 60, 100, 140} { // inside the prefix, inside the token
		screen.Reset()
		m := &maskWriter{w: &screen}
		m.Write([]byte(out[:cut]))
		m.Write([]byte(out[cut:]))
		m.Flush()
		if s := screen.String(); strings.Contains(s, fakeSetupToken[13:40]) || !strings.Contains(s, "hidden") || !strings.Contains(s, "Store this token") {
			t.Errorf("cut at %d: %q", cut, s)
		}
	}
}

// A saved write grant makes its folder sandbox-writable: a claude there is not run.
func TestLoginClaudeRefusesGrantedFolder(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	granted := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(granted, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(granted, "claude"), []byte("#!/bin/sh\necho "+fakeSetupToken+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath, _ := policy.ConfigPath()
	if err := (policy.Config{AllowWrite: []string{granted}}).Save(cfgPath); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", granted+string(os.PathListSeparator)+os.Getenv("PATH"))
	if code := cmdLogin("login", []string{"claude"}); code == 0 {
		t.Fatal("ran a claude from a saved write grant")
	}
	if _, err := session.LoadClaudeToken(); err == nil {
		t.Fatal("token saved")
	}
}
