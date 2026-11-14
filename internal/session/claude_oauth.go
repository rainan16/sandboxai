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
}

func claudeOAuthToken() (string, error) {
	c := &claudeOAuth
	c.Lock()
	defer c.Unlock()
	if c.token != "" && time.Now().Before(c.until) {
		return c.token, nil
	}
	raw, err := claudeCredentials()
	if err != nil {
		return "", fmt.Errorf("no Claude Code login found on the host (run `claude` once and log in): %w", err)
	}
	var cred struct {
		OAuth struct {
			AccessToken string `json:"accessToken"`
			ExpiresAt   int64  `json:"expiresAt"` // ms
		} `json:"claudeAiOauth"`
	}
	if err := json.Unmarshal(raw, &cred); err != nil || cred.OAuth.AccessToken == "" {
		return "", errors.New("no OAuth token in the Claude Code login (run `claude` on the host and log in)")
	}
	exp := time.UnixMilli(cred.OAuth.ExpiresAt)
	if cred.OAuth.ExpiresAt > 0 && time.Now().After(exp) {
		// We do not refresh ourselves: the refresh token rotates and belongs to Claude Code.
		return "", errors.New("the Claude Code login on the host has expired: run `claude` once outside the sandbox to refresh it")
	}
	c.token = cred.OAuth.AccessToken
	c.until = time.Now().Add(30 * time.Second)
	if cred.OAuth.ExpiresAt > 0 && exp.Before(c.until) {
		c.until = exp
	}
	return c.token, nil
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
