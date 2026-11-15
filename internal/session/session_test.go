package session

import (
	"context"
	"errors"
	"io"
	"log"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rainan16/sandboxai/internal/policy"
	"github.com/rainan16/sandboxai/internal/proxy"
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
	if env["ANTHROPIC_API_KEY"] != proxy.Placeholder {
		t.Errorf("ANTHROPIC_API_KEY = %q, want placeholder", env["ANTHROPIC_API_KEY"])
	}
	if want := "http://" + proxy.RouteHost("anthropic"); !strings.HasPrefix(env["ANTHROPIC_BASE_URL"], want) {
		t.Errorf("ANTHROPIC_BASE_URL = %q, want prefix %q", env["ANTHROPIC_BASE_URL"], want)
	}
	if _, ok := env["HTTPS_PROXY"]; ok {
		t.Error("HTTPS_PROXY set; srt sets the proxy variables itself")
	}
	if env["FIXED"] != "1" {
		t.Errorf("SetEnv lost: %v", s.Env)
	}
	if !strings.HasPrefix(s.ProxyTCP, "127.0.0.1:") {
		t.Errorf("ProxyTCP = %q, want loopback", s.ProxyTCP)
	}
	if s.ProxyToken == "" {
		t.Error("no proxy token: any local process could use the proxy")
	}
	for _, kv := range s.Env {
		if strings.Contains(kv, s.ProxyToken) {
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
	if s.ProxyTCP != "" || len(s.Env) != 0 {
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
		"expired":   {raw: `{"claudeAiOauth":{"accessToken":"tok","expiresAt":` + itoa(past) + `}}`, wantErr: "expired"},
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
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
