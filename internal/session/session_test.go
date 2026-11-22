package session

import (
	"context"
	"errors"
	"io"
	"log"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rainan16/sandboxai/internal/policy"
)

func envMap(env []string) map[string]string {
	m := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	return m
}

// The sandbox env gets a placeholder key and a route base URL, never the real key.
func TestStartEnvHasNoSecret(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-real")
	pol := policy.Default(t.TempDir())
	pol.SetEnv = map[string]string{"FIXED": "1"}
	if err := pol.AddRoute("anthropic"); err != nil {
		t.Fatal(err)
	}
	s, cleanup, err := Start(context.Background(), pol, []string{"true"}, log.New(io.Discard, "", 0), HostHeaders)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	for _, kv := range s.Env {
		if strings.Contains(kv, "sk-real") {
			t.Fatalf("real key in sandbox env: %s", kv)
		}
	}
	env := envMap(s.Env)
	if env["ANTHROPIC_API_KEY"] != policy.Placeholder {
		t.Errorf("ANTHROPIC_API_KEY = %q, want placeholder", env["ANTHROPIC_API_KEY"])
	}
	if want := "http://" + policy.RouteHost("anthropic"); !strings.HasPrefix(env["ANTHROPIC_BASE_URL"], want) {
		t.Errorf("ANTHROPIC_BASE_URL = %q, want prefix %q", env["ANTHROPIC_BASE_URL"], want)
	}
	if _, ok := env["HTTPS_PROXY"]; ok {
		t.Error("HTTPS_PROXY set; srt sets the proxy variables itself")
	}
	if env["FIXED"] != "1" {
		t.Errorf("SetEnv lost: %v", s.Env)
	}
	u, err := url.Parse(s.ProxyURL)
	if err != nil || u.Scheme != "http" || !strings.HasPrefix(u.Host, "127.0.0.1:") {
		t.Fatalf("ProxyURL = %q (%v), want http on loopback", s.ProxyURL, err)
	}
	token, _ := u.User.Password()
	if token == "" {
		t.Fatal("no proxy token: any local process could use the proxy")
	}
	for _, kv := range s.Env {
		if strings.Contains(kv, token) {
			t.Fatalf("proxy token in sandbox env: %s", kv)
		}
	}
}

// A dry run reads no secret: it starts even when the host has none.
func TestStartDryRunReadsNoSecret(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "")
	pol := policy.Default(t.TempDir())
	if err := pol.AddRoute("anthropic"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Start(context.Background(), pol, []string{"true"}, log.New(io.Discard, "", 0), HostHeaders); err == nil {
		t.Fatal("HostHeaders: started without the host secret")
	}
	_, cleanup, err := Start(context.Background(), pol, []string{"true"}, log.New(io.Discard, "", 0), NoHeaders)
	if err != nil {
		t.Fatal(err)
	}
	cleanup()
}

// No network granted: no proxy is started and no proxy variables are set.
func TestStartWithoutNetwork(t *testing.T) {
	pol := policy.Default(t.TempDir())
	s, cleanup, err := Start(context.Background(), pol, []string{"true"}, log.New(io.Discard, "", 0), HostHeaders)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if s.ProxyURL != "" || len(s.Env) != 0 {
		t.Fatalf("network not closed: %+v", s)
	}
}

func TestHostSecretFromEnv(t *testing.T) {
	r := policy.Presets["openai"]
	t.Setenv(r.SecretFrom, "sk-host")
	if v, err := HostSecret(r); err != nil || v != "sk-host" {
		t.Fatalf("HostSecret = %q, %v", v, err)
	}
	t.Setenv(r.SecretFrom, "")
	if _, err := HostSecret(r); err == nil {
		t.Fatal("missing host secret must be an error")
	}
}

// The long-lived token is read on the host only; inside, CLAUDE_CODE_OAUTH_TOKEN
// holds the placeholder and ANTHROPIC_AUTH_TOKEN is not set (Claude Code ranks
// it first and would treat the run as API billing, F52).
func TestClaudeSetupToken(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat-real")
	pol := policy.Default(t.TempDir())
	if _, ok := pol.ApplyAgent([]string{"claude"}); !ok {
		t.Fatal("claude preset not applied")
	}
	r := pol.Network.Routes[0]
	if v, err := HostSecret(r); err != nil || v != "sk-ant-oat-real" {
		t.Fatalf("HostSecret = %q, %v", v, err)
	}
	s, cleanup, err := Start(context.Background(), pol, []string{"claude"}, log.New(io.Discard, "", 0), HostHeaders)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	for _, kv := range s.Env {
		if strings.Contains(kv, "sk-ant-oat-real") {
			t.Fatalf("real token in sandbox env: %s", kv)
		}
	}
	env := envMap(s.Env)
	if env["CLAUDE_CODE_OAUTH_TOKEN"] != policy.Placeholder {
		t.Errorf("CLAUDE_CODE_OAUTH_TOKEN = %q, want placeholder", env["CLAUDE_CODE_OAUTH_TOKEN"])
	}
	if v, ok := env["ANTHROPIC_AUTH_TOKEN"]; ok {
		t.Errorf("ANTHROPIC_AUTH_TOKEN=%q inside: Claude Code would rank it first (API billing)", v)
	}

	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "")
	if _, err := HostSecret(r); err == nil || !strings.Contains(err.Error(), "setup-token") {
		t.Fatalf("unset token: err = %v", err)
	}
}

func TestReadClaudeLogin(t *testing.T) {
	old := claudeCredentials
	defer func() { claudeCredentials = old }()
	claudeCredentials = func() ([]byte, error) {
		return []byte(`{"claudeAiOauth":{"accessToken":"tok","expiresAt":1763900000000,"refreshTokenExpiresAt":1765900000000}}`), nil
	}
	l, err := ReadClaudeLogin()
	if err != nil || !l.Expires.Equal(time.UnixMilli(1763900000000)) || !l.SignInEnds.Equal(time.UnixMilli(1765900000000)) {
		t.Fatalf("login %+v, %v", l, err)
	}
	// Both times are optional.
	claudeCredentials = func() ([]byte, error) { return []byte(`{"claudeAiOauth":{"accessToken":"tok"}}`), nil }
	if l, err := ReadClaudeLogin(); err != nil || !l.Expires.IsZero() || !l.SignInEnds.IsZero() {
		t.Fatalf("login without times %+v, %v", l, err)
	}
}

func TestClaudeOAuthToken(t *testing.T) {
	old := claudeCredentials
	defer func() { claudeCredentials = old }()
	future := time.Now().Add(time.Hour).UnixMilli()
	past := time.Now().Add(-time.Hour).UnixMilli()

	for name, tc := range map[string]struct {
		raw     string
		err     error
		want    string
		wantErr string
	}{
		"valid":     {raw: `{"claudeAiOauth":{"accessToken":"tok","expiresAt":` + itoa(future) + `}}`, want: "tok"},
		"no expiry": {raw: `{"claudeAiOauth":{"accessToken":"tok"}}`, want: "tok"},
		"expired":   {raw: `{"claudeAiOauth":{"accessToken":"tok","expiresAt":` + itoa(past) + `}}`, wantErr: "has expired: run `claude` once outside the sandbox to refresh it; for long runs save a one-year token with `sandboxai login claude`"},
		"no token":  {raw: `{"claudeAiOauth":{}}`, wantErr: "no OAuth token"},
		"bad json":  {raw: `{`, wantErr: "no OAuth token"},
		"no login":  {err: errors.New("not found"), wantErr: "no Claude Code login"},
	} {
		t.Run(name, func(t *testing.T) {
			claudeOAuth.token, claudeOAuth.until = "", time.Time{}
			claudeCredentials = func() ([]byte, error) { return []byte(tc.raw), tc.err }
			got, err := claudeOAuthToken()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("token = %q, %v", got, err)
			}
		})
	}

	// A fresh token is cached: the store is not read again.
	claudeOAuth.token, claudeOAuth.until = "", time.Time{}
	reads := 0
	claudeCredentials = func() ([]byte, error) {
		reads++
		return []byte(`{"claudeAiOauth":{"accessToken":"tok"}}`), nil
	}
	for range 3 {
		if _, err := claudeOAuthToken(); err != nil {
			t.Fatal(err)
		}
	}
	if reads != 1 {
		t.Fatalf("credential store read %d times, want 1", reads)
	}
	// The run banner reuses the login the proxy read (no second Keychain prompt).
	if _, err := CurrentClaudeLogin(); err != nil || reads != 1 {
		t.Fatalf("CurrentClaudeLogin: %v, store read %d times, want 1", err, reads)
	}
	claudeOAuth.login = ClaudeLogin{}
	if _, err := CurrentClaudeLogin(); err != nil || reads != 2 {
		t.Fatalf("CurrentClaudeLogin without a cached login: %v, store read %d times, want 2", err, reads)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
