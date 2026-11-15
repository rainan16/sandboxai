package session

import (
	"errors"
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
