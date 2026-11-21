package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rainan16/sandboxai/internal/session"
)

func TestClaudeAuth(t *testing.T) {
	old := readClaudeLogin
	defer func() { readClaudeLogin = old }()
	now := time.Date(2026, 11, 21, 9, 0, 0, 0, time.Local)
	t.Setenv("HOME", t.TempDir()) // no saved token
	for _, k := range []string{"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN"} {
		t.Setenv(k, "")
	}

	for name, tc := range map[string]struct {
		env   map[string]string
		login session.ClaudeLogin
		err   error
		dry   bool
		want  []string // one entry per note; "!" = a warning
	}{
		"api key":     {env: map[string]string{"ANTHROPIC_API_KEY": "secret-value"}, want: []string{"ANTHROPIC_API_KEY from the host"}},
		"setup token": {env: map[string]string{"CLAUDE_CODE_OAUTH_TOKEN": "secret-value"}, want: []string{"CLAUDE_CODE_OAUTH_TOKEN from the host"}},
		"login valid": {login: session.ClaudeLogin{Expires: now.Add(3 * time.Hour), SignInEnds: now.Add(20 * 24 * time.Hour)},
			want: []string{"valid until 12:00; renewed only when `claude` runs on the host (for long runs save a one-year token with `sandboxai login claude`"}},
		"login tomorrow":  {login: session.ClaudeLogin{Expires: now.Add(20 * time.Hour)}, want: []string{"valid until Nov 22 05:00"}},
		"login no expiry": {want: []string{"Claude login from the host"}},
		"login expired": {login: session.ClaudeLogin{Expires: now.Add(-time.Hour)},
			want: []string{"!expired at 08:00: run `claude` on the host to renew it; for long runs save a one-year token with `sandboxai login claude`"}},
		"sign-in ends": {login: session.ClaudeLogin{Expires: now.Add(time.Hour), SignInEnds: now.Add(2 * 24 * time.Hour)},
			want: []string{"valid until 10:00", "!sign-in on the host ends at Nov 23 09:00: run `claude auth login`"}},
		"sign-in ended": {login: session.ClaudeLogin{Expires: now.Add(time.Hour), SignInEnds: now.Add(-time.Hour)},
			want: []string{"valid until 10:00", "!sign-in on the host ended at 08:00"}},
		"no login": {err: errors.New("no Claude Code login found on the host"), want: []string{"!no Claude Code login"}},
		"dry run":  {err: errors.New("must not be read"), dry: true, want: []string{"expiry checked at start"}},
		"gateway variables": {env: map[string]string{"ANTHROPIC_API_KEY": "secret-value", "ANTHROPIC_BASE_URL": "https://gw", "ANTHROPIC_AUTH_TOKEN": "secret-value"},
			want: []string{"ANTHROPIC_API_KEY from", "ANTHROPIC_BASE_URL on the host is not used", "ANTHROPIC_AUTH_TOKEN on the host is not used"}},
	} {
		t.Run(name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			readClaudeLogin = func() (session.ClaudeLogin, error) { return tc.login, tc.err }
			notes := claudeAuth(now, !tc.dry)
			if len(notes) != len(tc.want) {
				t.Fatalf("notes %+v, want %q", notes, tc.want)
			}
			for i, w := range tc.want {
				n := notes[i]
				if n.warn != strings.HasPrefix(w, "!") || !strings.Contains(n.text, strings.TrimPrefix(w, "!")) {
					t.Errorf("note %d = %+v, want %q", i, n, w)
				}
				if strings.Contains(n.text, "secret-value") {
					t.Errorf("note shows a credential: %q", n.text)
				}
			}
		})
	}
}

func TestClaudeAuthSavedToken(t *testing.T) {
	oldLoad := loadClaudeToken
	defer func() { loadClaudeToken = oldLoad }()
	now := time.Date(2026, 11, 21, 9, 0, 0, 0, time.Local)
	t.Setenv("HOME", t.TempDir())
	for _, k := range []string{"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN"} {
		t.Setenv(k, "")
	}
	if err := session.SaveClaudeToken(session.SavedClaudeToken{Token: "sk-ant-oat01-" + strings.Repeat("x", 95), Created: now}); err != nil {
		t.Fatal(err)
	}
	day := 24 * time.Hour
	for name, tc := range map[string]struct {
		created time.Time
		err     error
		dry     bool
		want    []string
	}{
		"fresh":      {created: now, want: []string{"saved Claude token (`sandboxai login claude`), valid until about 2027-11-21"}},
		"renew soon": {created: now.Add(-340 * day), want: []string{"valid until about 2026-12-16", "!ends about 2026-12-16: run `sandboxai login claude` again"}},
		"expired":    {created: now.Add(-400 * day), want: []string{"!has expired: run `sandboxai login claude` again"}},
		"damaged":    {err: errors.New("claude-token.json is damaged: run `sandboxai login claude` again"), want: []string{"!damaged"}},
		"dry run":    {err: errors.New("must not be read"), dry: true, want: []string{"saved Claude token (`sandboxai login claude`; expiry checked at start)"}},
	} {
		t.Run(name, func(t *testing.T) {
			loadClaudeToken = func() (session.SavedClaudeToken, error) {
				return session.SavedClaudeToken{Token: "x", Created: tc.created}, tc.err
			}
			notes := claudeAuth(now, !tc.dry)
			if len(notes) != len(tc.want) {
				t.Fatalf("notes %+v, want %q", notes, tc.want)
			}
			for i, w := range tc.want {
				if n := notes[i]; n.warn != strings.HasPrefix(w, "!") || !strings.Contains(n.text, strings.TrimPrefix(w, "!")) {
					t.Errorf("note %d = %+v, want %q", i, n, w)
				}
			}
		})
	}
}
