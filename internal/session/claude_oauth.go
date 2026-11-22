package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/rainan16/sandboxai/internal/policy"
)

// Claude Code keeps its subscription login in the macOS Keychain (item
// "Claude Code-credentials") or, elsewhere, in ~/.claude/.credentials.json.
// We read the access token on the host for every request (cached briefly), so
// a token refreshed by Claude Code on the host is picked up. The sandbox never
// sees it: both stores are on the deny list.
var claudeOAuth struct {
	sync.Mutex
	token string
	until time.Time
	login ClaudeLogin // last login read, for the run banner
}

// ClaudeLongLived is the fix named whenever the host login runs out.
const ClaudeLongLived = "for long runs save a one-year token with `sandboxai login claude`"

// ClaudeLogin is the part of the host login sandboxai uses. The expiry times
// are zero when the login does not say.
type ClaudeLogin struct {
	token string
	// Expires: the access token (hours; Claude Code renews it when it runs
	// on the host). SignInEnds: the refresh token (weeks; then only a new
	// login helps). Claude Code does not document the second field.
	Expires, SignInEnds time.Time
}

// ReadClaudeLogin reads the host login without checking its expiry.
func ReadClaudeLogin() (ClaudeLogin, error) {
	raw, err := claudeCredentials()
	if err != nil {
		return ClaudeLogin{}, fmt.Errorf("no Claude Code login found on the host (run `claude` once and log in): %w", err)
	}
	var cred struct {
		OAuth struct {
			AccessToken           string `json:"accessToken"`
			ExpiresAt             int64  `json:"expiresAt"`             // ms
			RefreshTokenExpiresAt int64  `json:"refreshTokenExpiresAt"` // ms
		} `json:"claudeAiOauth"`
	}
	if err := json.Unmarshal(raw, &cred); err != nil || cred.OAuth.AccessToken == "" {
		return ClaudeLogin{}, errors.New("no OAuth token in the Claude Code login (run `claude` on the host and log in)")
	}
	l := ClaudeLogin{token: cred.OAuth.AccessToken}
	if ms := cred.OAuth.ExpiresAt; ms > 0 {
		l.Expires = time.UnixMilli(ms)
	}
	if ms := cred.OAuth.RefreshTokenExpiresAt; ms > 0 {
		l.SignInEnds = time.UnixMilli(ms)
	}
	return l, nil
}

// CurrentClaudeLogin returns the login the proxy last read, so the run banner
// needs no second Keychain access (one more macOS prompt); else it reads it.
func CurrentClaudeLogin() (ClaudeLogin, error) {
	c := &claudeOAuth
	c.Lock()
	l := c.login
	c.Unlock()
	if l.token != "" {
		return l, nil
	}
	return ReadClaudeLogin()
}

func claudeOAuthToken() (string, error) {
	c := &claudeOAuth
	c.Lock()
	defer c.Unlock()
	if c.token != "" && time.Now().Before(c.until) {
		return c.token, nil
	}
	l, err := ReadClaudeLogin()
	if err != nil {
		return "", err
	}
	if !l.Expires.IsZero() && time.Now().After(l.Expires) {
		// We do not refresh ourselves: the refresh token rotates and belongs to Claude Code.
		return "", errors.New("the Claude Code login on the host has expired: run `claude` once outside the sandbox to refresh it; " + ClaudeLongLived)
	}
	c.token, c.login = l.token, l
	c.until = time.Now().Add(30 * time.Second)
	if !l.Expires.IsZero() && l.Expires.Before(c.until) {
		c.until = l.Expires
	}
	return c.token, nil
}

// claudeSetupToken returns the long-lived token from `claude setup-token`
// that the user exported on the host.
func claudeSetupToken() (string, error) {
	if v := os.Getenv(policy.ClaudeSetupToken); v != "" {
		return v, nil
	}
	return "", errors.New("CLAUDE_CODE_OAUTH_TOKEN is not set on the host (create one with `claude setup-token`)")
}

// claudeCredentials returns the raw login JSON. A variable so tests do not touch the real login.
var claudeCredentials = func() ([]byte, error) {
	if runtime.GOOS == "darwin" {
		if out, err := exec.Command("security", "find-generic-password", "-s", "Claude Code-credentials", "-w").Output(); err == nil {
			return out, nil
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	return os.ReadFile(filepath.Join(home, ".claude", ".credentials.json"))
}
