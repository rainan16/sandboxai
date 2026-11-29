// Package backend runs a command under the sandbox engine. Today that is
// Anthropic srt on macOS, Linux and WSL2 (ADR 0010).
//
// SandboxAI never falls back to a weaker sandbox: if srt cannot enforce the
// policy, it refuses to start.
package backend

import (
	"context"
	"fmt"
	"io"
	"runtime"

	"github.com/rainan16/sandboxai/internal/platform"
	"github.com/rainan16/sandboxai/internal/policy"
)

// NewSession: the sandboxed command runs in a session of its own, without
// the terminal's foreground process group. srt starts bwrap with
// --new-session on Linux and WSL2 (F58: no SIGWINCH; F14: herdr does not see
// the agent); macOS Seatbelt keeps the command in the foreground group.
const NewSession = runtime.GOOS == "linux"

// Backend enforces a Policy around a command.
type Backend interface {
	Name() string
	// Check returns nil if the backend can fully enforce policies on this host,
	// otherwise an error explaining what is missing (shown by `sandboxai doctor`).
	Check(p platform.Info) error
	// Plan returns a human-readable description of what Run would execute.
	Plan(s *Session) (string, error)
	// Settings returns the engine's settings file Run would write, with
	// per-run values (proxy token, runtime dir) as placeholders.
	Settings(s *Session) ([]byte, error)
	// Run executes the session's command inside the sandbox and returns its exit code.
	Run(ctx context.Context, s *Session) (int, error)
}

// Session is everything a backend needs for one run.
type Session struct {
	Policy policy.Policy
	Argv   []string
	// ProxyURL is our proxy's loopback URL with the per-run credentials
	// (srt's parentProxy), empty without a proxy. It goes into srt's
	// settings file only, never into the sandbox.
	ProxyURL string
	// Env is added to the filtered environment: API base URLs and placeholder
	// keys. Never contains real secrets.
	Env []string
	// GitConfig, when set, is the sandbox's global git config (the host's
	// user.name and user.email only): written into the run's private temp
	// dir, GIT_CONFIG_GLOBAL points there. GitIgnore (the host's global
	// ignore patterns, may be empty) goes next to it as core.excludesFile.
	GitConfig, GitIgnore []byte
	// Stdout and Stderr replace the terminal when set (used by escape tests).
	Stdout, Stderr io.Writer
}

// Requirement is one host dependency of the backend, as `sandboxai doctor` shows it.
type Requirement struct {
	Name    string
	Have    string // found version or path; empty if missing
	Want    string // required version, if any
	OK      bool
	Problem string // why it is not OK, with the fix if known
}

// Requirements lists the backend's host dependencies and whether each is met.
func Requirements(p platform.Info) []Requirement {
	if !supported(p) {
		return []Requirement{{Name: "backend", Problem: fmt.Sprintf("no backend for %s yet (srt on macOS, Linux and WSL2)", p.OS)}}
	}
	return srtRequirements(p)
}

// Select returns the backend for this host, or an error if it cannot run here.
func Select(p platform.Info) (Backend, error) {
	if !supported(p) {
		return nil, fmt.Errorf("no backend for %s yet (srt on macOS, Linux and WSL2)", p.OS)
	}
	b := srt{linux: p.OS == "linux"}
	if b.linux {
		b.seccompHelper, _ = seccompHelper() // not found: Check refuses the host
	}
	return b, b.Check(p)
}

func supported(p platform.Info) bool { return p.OS == "darwin" || p.OS == "linux" }
