package session

import (
	"context"
	"io"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rainan16/sandboxai/internal/policy"
	"github.com/rainan16/sandboxai/internal/proxy"
)

// fakeSetupToken has the shape of a real one (prefix + 95 characters).
var fakeSetupToken = "sk-ant-oat01-" + strings.Repeat("aB3_-", 19)

// setupTokenOutput is what `claude setup-token` printed through a pipe
// (Claude Code 2.1.311), with a fake token.
func setupTokenOutput(tok string) string {
	return "\x1b[?2004h\x1b[?2031h\x1b[?1004hWelcome to Claude Code v2.1.311\n\n" +
		" Browser didn't open? Use the url below to sign in (c to copy)\n\n" +
		"\x1b]8;id=x;https://claude.com/cai/oauth/authorize?code=true\x07https://claude.com/cai/oauth/authorize?code=true\x1b]8;;\x07\n\n" +
		" Paste code here if prompted >Welcome to Claude Code v2.1.311\n\n" +
		" ✓ Long-lived authentication token created successfully!\n\n" +
		" Your OAuth token (valid for 1 year):\n\n" +
		" " + tok + "\n\n" +
		" Store this token securely. You won't be able to see it again.\n\n" +
		" Use this token by setting: export CLAUDE_CODE_OAUTH_TOKEN=<token>\n\n" +
		"\x1b[>4m\x1b[<u\x1b[?1004l\x1b[?2031l\x1b[?2004l"
}

func TestFindSetupToken(t *testing.T) {
	for name, tc := range map[string]struct{ out, want string }{
		"real output":   {setupTokenOutput(fakeSetupToken), fakeSetupToken},
		"colored token": {" \x1b[1m" + fakeSetupToken + "\x1b[22m\n", fakeSetupToken},
		"last one wins": {"sk-ant-oat01-" + strings.Repeat("x", 50) + "\n" + fakeSetupToken, fakeSetupToken},
		"no token":      {setupTokenOutput("(failed)"), ""},
		"too short":     {"sk-ant-oat01-abc", ""},
		"api key":       {"sk-ant-api03-" + strings.Repeat("x", 90), ""},
		// A cursor code between token and next word must not glue them.
		"glued redraw": {" " + fakeSetupToken + "\x1b[2KStore", fakeSetupToken},
		// Cut by an 80-column wrap: not taken (the user pastes it instead).
		"wrapped": {" " + fakeSetupToken[:70] + "\n" + fakeSetupToken[70:], ""},
	} {
		if got := FindSetupToken([]byte(tc.out)); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	if m := string(MaskSetupToken([]byte(setupTokenOutput(fakeSetupToken)))); strings.Contains(m, fakeSetupToken) || !strings.Contains(m, "hidden") {
		t.Errorf("token not masked: %q", m)
	}
}

func TestSavedClaudeToken(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if _, err := LoadClaudeToken(); err == nil || !strings.Contains(err.Error(), "sandboxai login claude") {
		t.Fatalf("no token: err = %v", err)
	}
	if removed, err := DeleteClaudeToken(); removed || err != nil {
		t.Fatalf("delete without token: %v %v", removed, err)
	}
	created := time.Now().UTC().Truncate(time.Second)
	if err := SaveClaudeToken(SavedClaudeToken{Token: fakeSetupToken, Created: created}); err != nil {
		t.Fatal(err)
	}
	path, _ := policy.ClaudeTokenPath()
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("token file: %v %v, want mode 0600", fi.Mode(), err)
	}
	got, err := LoadClaudeToken()
	if err != nil || got.Token != fakeSetupToken || !got.Created.Equal(created) || !got.Expires().Equal(created.Add(ClaudeTokenLife)) {
		t.Fatalf("load: %+v %v", got, err)
	}
	if v, err := claudeSavedToken(); err != nil || v != fakeSetupToken {
		t.Fatalf("route secret: %q %v", v, err)
	}

	// A year later the route refuses it with the fix.
	if err := SaveClaudeToken(SavedClaudeToken{Token: fakeSetupToken, Created: created.Add(-ClaudeTokenLife - time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := claudeSavedToken(); err == nil || !strings.Contains(err.Error(), "expired") || strings.Contains(err.Error(), fakeSetupToken) {
		t.Fatalf("expired: err = %v", err)
	}

	// A damaged file names the fix and never echoes its content.
	if err := os.WriteFile(path, []byte(`{"token":"not-a-token-`+fakeSetupToken[:20]+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadClaudeToken(); err == nil || !strings.Contains(err.Error(), "login claude") || strings.Contains(err.Error(), "not-a-token") {
		t.Fatalf("damaged: err = %v", err)
	}
	if removed, err := DeleteClaudeToken(); !removed || err != nil {
		t.Fatalf("delete: %v %v", removed, err)
	}
}

// The claude preset picks up the saved token; inside only the placeholder.
func TestStartWithSavedToken(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "")
	if err := SaveClaudeToken(SavedClaudeToken{Token: fakeSetupToken, Created: time.Now()}); err != nil {
		t.Fatal(err)
	}
	pol := policy.Default(t.TempDir())
	if _, ok := pol.ApplyAgent([]string{"claude"}); !ok {
		t.Fatal("claude preset not applied")
	}
	if r := pol.Network.Routes[0]; r.Source != "claude-saved-token" || r.SecretFrom != "CLAUDE_CODE_OAUTH_TOKEN" {
		t.Fatalf("route %+v", r)
	}
	s, cleanup, err := Start(context.Background(), pol, []string{"claude"}, log.New(io.Discard, "", 0), HostHeaders)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	for _, kv := range s.Env {
		if strings.Contains(kv, fakeSetupToken) {
			t.Fatalf("saved token in sandbox env: %s", kv)
		}
	}
	env := envMap(s.Env)
	if env["CLAUDE_CODE_OAUTH_TOKEN"] != proxy.Placeholder {
		t.Errorf("CLAUDE_CODE_OAUTH_TOKEN = %q, want placeholder", env["CLAUDE_CODE_OAUTH_TOKEN"])
	}
	if v, ok := env["ANTHROPIC_AUTH_TOKEN"]; ok {
		t.Errorf("ANTHROPIC_AUTH_TOKEN=%q inside: Claude Code would rank it first (API billing)", v)
	}
}

// Start reads the claude route's credential (proxy.New fails early): an
// expired login stops the run with the fix, and a good one is cached, so the
// banner after Start does not read the Keychain again.
func TestStartChecksClaudeLogin(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "")
	old := claudeCredentials
	defer func() { claudeCredentials = old }()
	pol := policy.Default(t.TempDir())
	if _, ok := pol.ApplyAgent([]string{"claude"}); !ok {
		t.Fatal("claude preset not applied")
	}
	reads, exp := 0, time.Now().Add(-time.Minute)
	claudeCredentials = func() ([]byte, error) {
		reads++
		return []byte(`{"claudeAiOauth":{"accessToken":"tok","expiresAt":` + itoa(exp.UnixMilli()) + `}}`), nil
	}
	claudeOAuth.token, claudeOAuth.until, claudeOAuth.login = "", time.Time{}, ClaudeLogin{}
	if _, _, err := Start(context.Background(), pol, []string{"claude"}, log.New(io.Discard, "", 0), HostHeaders); err == nil || !strings.Contains(err.Error(), "sandboxai login claude") {
		t.Fatalf("expired login: Start err = %v", err)
	}
	exp, reads = time.Now().Add(time.Hour), 0
	s, cleanup, err := Start(context.Background(), pol, []string{"claude"}, log.New(io.Discard, "", 0), HostHeaders)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if l, err := CurrentClaudeLogin(); err != nil || reads != 1 || !l.Expires.Equal(time.UnixMilli(exp.UnixMilli())) {
		t.Fatalf("banner after Start: %+v %v, store read %d times, want 1", l, err, reads)
	}
	// The login shows as a subscription inside (F52), never as API billing.
	env := envMap(s.Env)
	if env["CLAUDE_CODE_OAUTH_TOKEN"] != proxy.Placeholder {
		t.Errorf("CLAUDE_CODE_OAUTH_TOKEN = %q, want placeholder", env["CLAUDE_CODE_OAUTH_TOKEN"])
	}
	if v, ok := env["ANTHROPIC_AUTH_TOKEN"]; ok {
		t.Errorf("ANTHROPIC_AUTH_TOKEN=%q inside: Claude Code would rank it first (API billing)", v)
	}
}
