// Package session starts the egress proxy for a run and builds the
// environment the sandboxed agent sees (API base URLs, placeholder keys)
// without ever exposing a real secret.
package session

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"slices"
	"strings"

	"github.com/rainan16/sandboxai/internal/backend"
	"github.com/rainan16/sandboxai/internal/platform"
	"github.com/rainan16/sandboxai/internal/policy"
	"github.com/rainan16/sandboxai/internal/proxy"
)

// HostSecret reads a route's credential on the host side: the host
// environment, the Claude Code login (macOS Keychain) or its long-lived token
// (host CLAUDE_CODE_OAUTH_TOKEN: the claude-* sources are read here before
// SecretFrom, which names the same variable for the placeholder inside), or
// OpenCode's key store.
// Next: generic OS keychain (Windows Credential Manager, Secret Service).
func HostSecret(r policy.Route) (string, error) {
	switch r.Source {
	case "claude-oauth":
		return claudeOAuthToken()
	case "claude-setup-token":
		return claudeSetupToken()
	case "claude-saved-token":
		return claudeSavedToken()
	case "git-credential":
		return gitCredential(r.GitHost)
	}
	if v := os.Getenv(r.SecretFrom); v != "" {
		return v, nil // also for opencode-auth: the host env var wins
	}
	if r.Source == "opencode-auth" {
		return openCodeKey(r.Helper, r.Name)
	}
	return "", fmt.Errorf("secret %s is not set on the host (export it before running sandboxai)", r.SecretFrom)
}

// HostHeaders returns the headers the proxy adds on a route: the MCP server's
// own headers from the host config, or the route's header with HostSecret.
func HostHeaders(r policy.Route) (map[string]string, error) {
	if r.Source == "claude-mcp" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		return policy.ClaudeMCPHeaders(home, r.MCPScope, r.MCPServer)
	}
	v, err := HostSecret(r)
	if err != nil {
		return nil, err
	}
	return map[string]string{r.Header: r.Prefix + v}, nil
}

// NoHeaders stands in for HostHeaders in a dry run: it reads no secret.
func NoHeaders(policy.Route) (map[string]string, error) { return nil, nil }

// Start prepares a session. headers is HostHeaders, or NoHeaders for a dry run. The returned cleanup must be called after the run.
// Our proxy listens on a host loopback port and is srt's parentProxy: srt sets
// the proxy variables inside and forwards to us with the per-run token. Routes use a fake host so the
// request goes through srt's proxy.
func Start(ctx context.Context, pol policy.Policy, argv []string, logger *log.Logger, headers func(policy.Route) (map[string]string, error)) (*backend.Session, func(), error) {
	// Optional routes come up only if their credential can be read now;
	// else the run goes on without them. OpenCode logins also name the API
	// to use (Copilot plan or enterprise host).
	routes := pol.Network.Routes[:0:0]
	var ready []string
	for _, r := range pol.Network.Routes {
		if r.Optional {
			if _, err := headers(r); err != nil {
				platform.Warn(os.Stderr, fmt.Sprintf("%s is not available in this run: %v", r.Name, err))
				continue
			}
		}
		r = openCodeUpstream(r)
		if r.ReadyEnv != "" {
			ready = append(ready, r.ReadyEnv+"=1")
		}
		routes = append(routes, r)
	}
	pol.Network.Routes = routes
	env := append(setEnv(pol), ready...)
	// git URLs of the hosts whose git route came up go to the route (F46).
	env = append(env, policy.GitInsteadOf(routes)...)
	s := &backend.Session{Policy: pol, Argv: argv, Env: env}
	s.GitConfig, s.GitIgnore = gitGlobal(pol)
	if !pol.NeedsProxy() {
		return s, func() {}, nil
	}
	srv, err := proxy.New(pol, headers, logger)
	if err != nil {
		return nil, nil, err
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	s.ProxyTCP, s.ProxyToken = l.Addr().String(), srv.Token()

	pctx, cancel := context.WithCancel(ctx)
	go srv.Serve(pctx, l)

	for _, r := range pol.Network.Routes {
		if r.BaseURLEnv == "" {
			continue // MCP routes: the URL is in the agent config, no key placeholder
		}
		s.Env = append(s.Env,
			r.BaseURLEnv+"=http://"+policy.RouteHost(r.Name)+r.BasePath,
			r.SecretFrom+"="+policy.Placeholder,
		)
	}
	return s, func() { cancel(); l.Close() }, nil
}

func setEnv(pol policy.Policy) []string {
	var out []string
	for k, v := range pol.SetEnv {
		out = append(out, k+"="+v)
	}
	slices.Sort(out)
	return out
}

// DenyOnly is a log writer that only shows blocked requests (default verbosity).
type DenyOnly struct{}

func (DenyOnly) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "DENY") {
		return os.Stderr.Write(p)
	}
	return len(p), nil
}
