package session

import (
	"context"
	"errors"
	"io"
	"log"
	"slices"
	"testing"

	"github.com/rainan16/sandboxai/internal/policy"
)

func stubOpenCodeExport(t *testing.T, out string, err error) {
	old := openCodeExport
	openCodeExport = func(string, string) ([]byte, error) { return []byte(out), err }
	openCodeKeys.m = nil
	t.Cleanup(func() { openCodeExport = old; openCodeKeys.m = nil })
}

func TestOpenCodeKey(t *testing.T) {
	r := policy.Route{Name: "anthropic", Source: "opencode-auth", SecretFrom: "ANTHROPIC_API_KEY", Helper: "/opt/opencode"}
	t.Setenv("ANTHROPIC_API_KEY", "")
	// The active key wins over an older one; OAuth entries are skipped.
	stubOpenCodeExport(t, `[{"active":false,"value":{"type":"key","key":"sk-old"}},
		{"active":true,"value":{"type":"oauth","access":"tok"}},
		{"active":true,"value":{"type":"key","key":"sk-active"}}]`, nil)
	if k, err := HostSecret(r); err != nil || k != "sk-active" {
		t.Errorf("key %q, %v", k, err)
	}
	// The host env var wins over the store.
	t.Setenv("ANTHROPIC_API_KEY", "sk-env")
	if k, _ := HostSecret(r); k != "sk-env" {
		t.Errorf("env key %q", k)
	}
	t.Setenv("ANTHROPIC_API_KEY", "")
	stubOpenCodeExport(t, `[]`, nil)
	if _, err := HostSecret(r); err == nil {
		t.Error("no stored key: want error")
	}
	stubOpenCodeExport(t, "", errors.New("not installed"))
	if _, err := HostSecret(r); err == nil {
		t.Error("export failed: want error")
	}
}

// A route without the preset's binary (e.g. from a policy file) runs nothing.
func TestOpenCodeKeyNeedsPresetBinary(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "")
	ran := false
	old := openCodeExport
	openCodeExport = func(string, string) ([]byte, error) { ran = true; return nil, nil }
	t.Cleanup(func() { openCodeExport = old; openCodeKeys.m = nil })
	if _, err := HostSecret(policy.Route{Name: "anthropic", Source: "opencode-auth", SecretFrom: "ANTHROPIC_API_KEY"}); err == nil || ran {
		t.Errorf("err %v, ran %v", err, ran)
	}
}

// Copilot: the stored GitHub token (refresh) of the active login, and the
// route goes to the API that login names.
func TestOpenCodeCopilotToken(t *testing.T) {
	r := policy.Route{Name: policy.CopilotRoute, Upstream: policy.CopilotUpstream, Source: "opencode-auth", Helper: "/opt/opencode"}
	stubOpenCodeExport(t, `[{"active":false,"value":{"type":"oauth","refresh":"gho_old","metadata":{"enterpriseUrl":"ghe.example.com"}}},
		{"active":true,"value":{"type":"oauth","refresh":"gho_active","access":"gho_active","expires":0}}]`, nil)
	if k, err := HostSecret(r); err != nil || k != "gho_active" {
		t.Errorf("token %q, %v", k, err)
	}
	for meta, want := range map[string]string{
		`{}`: policy.CopilotUpstream,
		`{"apiEndpoint":"https://api.business.githubcopilot.com/"}`: "https://api.business.githubcopilot.com",
		`{"enterpriseUrl":"https://ghe.example.com"}`:               "https://copilot-api.ghe.example.com",
	} {
		stubOpenCodeExport(t, `[{"active":true,"value":{"type":"oauth","refresh":"gho_x","metadata":`+meta+`}}]`, nil)
		_, err := HostHeaders(r)
		if got := openCodeUpstream(r); err != nil || got.Upstream != want {
			t.Errorf("%s: upstream %q, %v; want %s", meta, got.Upstream, err, want)
		}
	}
	for _, meta := range []string{`{"apiEndpoint":"http://plain.example"}`, `{"enterpriseUrl":"https://ghe.example.com:8443"}`, `{"enterpriseUrl":"ghe.example.com/x"}`} {
		stubOpenCodeExport(t, `[{"active":true,"value":{"type":"oauth","refresh":"gho_x","metadata":`+meta+`}}]`, nil)
		if _, err := HostSecret(r); err == nil {
			t.Errorf("%s: want refused (not guessed)", meta)
		}
	}
	// An API key entry is no Copilot login.
	stubOpenCodeExport(t, `[{"active":true,"value":{"type":"key","key":"sk-x"}}]`, nil)
	if _, err := HostSecret(r); err == nil {
		t.Error("key entry: want error")
	}
}

// A Copilot login that cannot be used leaves Copilot out; the run starts.
func TestStartWithoutCopilot(t *testing.T) {
	stubOpenCodeExport(t, `[]`, nil)
	pol := policy.Default(t.TempDir())
	pol.SetRoute(policy.Route{Name: policy.CopilotRoute, Upstream: policy.CopilotUpstream, Header: "Authorization", Prefix: "Bearer ", Source: "opencode-auth", Helper: "/opt/opencode", Optional: true, ReadyEnv: policy.CopilotReadyEnv})
	pol.Network.AllowDomains = []string{"example.com"}
	s, cleanup, err := Start(context.Background(), pol, []string{"true"}, log.New(io.Discard, "", 0), HostHeaders)
	if err != nil {
		t.Fatalf("run refused: %v", err)
	}
	if len(s.Policy.Network.Routes) != 0 || slices.Contains(s.Env, policy.CopilotReadyEnv+"=1") {
		t.Errorf("routes %+v, env %q", s.Policy.Network.Routes, s.Env)
	}
	cleanup()
	// A usable login: route up, ready inside, pointed at the login's API.
	stubOpenCodeExport(t, `[{"active":true,"value":{"type":"oauth","refresh":"gho_x","metadata":{"apiEndpoint":"https://api.business.githubcopilot.com"}}}]`, nil)
	s, cleanup, err = Start(context.Background(), pol, []string{"true"}, log.New(io.Discard, "", 0), HostHeaders)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if len(s.Policy.Network.Routes) != 1 || s.Policy.Network.Routes[0].Upstream != "https://api.business.githubcopilot.com" || !slices.Contains(s.Env, policy.CopilotReadyEnv+"=1") {
		t.Errorf("routes %+v, env %q", s.Policy.Network.Routes, s.Env)
	}
}
