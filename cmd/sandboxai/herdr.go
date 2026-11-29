package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/rainan16/sandboxai/internal/platform"
)

// herdr (a terminal workspace for agents) resumes a pane after a restart with
// the command its agent reported (F14). Claude's own herdr hook runs inside
// the sandbox, where herdr's socket is blocked, and herdr's built-in Claude
// resume, `claude --resume ID`, would start Claude outside the sandbox. So
// sandboxai reports the pane from the host, under its own source, with a
// resume command that starts sandboxai again with this run's flags. The agent
// never gets the socket (it could drive herdr). Resume commands came in herdr
// 0.9.2; sandboxai needs 0.9.5, the first tested with its session report.
//
// herdr finds an agent only in the pane's foreground process group. On
// macOS sandboxed Claude is in it. On Linux and WSL2 srt runs it in a session
// of its own (backend.NewSession), so herdr never sees Claude there (measured
// 2026-11-29, herdr 0.9.5): no working/idle state, and no resume either. The
// session report needs a reporter that holds the pane; herdr accepts a hold
// (report-agent) but clears it at once, as the agent it names is not in the
// pane. So sandboxai reports nothing there and says why (herdrCheck).

const (
	herdrMinVersion = "0.9.5"
	herdrSource     = "sandboxai" // the integration's ID; never "herdr:..."
	// Where herdr sees claude running in the pane (macOS), it keeps (saves)
	// a resume command only under the agent it detects; under "sandboxai" it
	// was dropped (2026-11-24, herdr 0.9.5). No --agent-session-id: with label
	// "claude", a session ID is all herdr would need for its own `claude
	// --resume ID` outside the sandbox; the ID is only in our command.
	herdrAgent    = "claude"
	herdrMaxArgs  = 64 // herdr's limits on a resume command
	herdrMaxBytes = 8 << 10
)

// herdrPane is the herdr pane this run is in.
type herdrPane struct {
	bin string // herdr binary that owns the pane
	id  string // pane ID
}

// herdrFromEnv finds the pane from the host env herdr sets (HERDR_ENV=1).
// The sandbox env never holds these.
func herdrFromEnv(getenv func(string) string) (herdrPane, bool) {
	if getenv("HERDR_ENV") != "1" || getenv("HERDR_PANE_ID") == "" {
		return herdrPane{}, false
	}
	bin := getenv("HERDR_BIN_PATH")
	if bin == "" {
		bin = "herdr"
	}
	return herdrPane{bin: bin, id: getenv("HERDR_PANE_ID")}, true
}

// herdrCheckArgv checks a resume command (see resumeArgv) against herdr's
// rules: herdr refuses any argument with an apostrophe or a control
// character, more than 64 arguments or more than 8 KiB (the first word,
// sandboxai, is a plain name on PATH).
func herdrCheckArgv(argv []string) error {
	if len(argv) > herdrMaxArgs {
		return fmt.Errorf("the resume command has more than %d words", herdrMaxArgs)
	}
	size := 0
	for _, a := range argv {
		size += len(a)
		if strings.ContainsRune(a, '\'') || strings.ContainsFunc(a, unicode.IsControl) {
			return fmt.Errorf("herdr refuses an apostrophe or control character in its resume command: %q", a)
		}
	}
	if size > herdrMaxBytes {
		return errors.New("the resume command is longer than 8 KiB")
	}
	return nil
}

// herdrVersion reads "herdr 0.9.5" from `herdr --version`.
func herdrVersion(out string) string {
	f := strings.Fields(out)
	if len(f) < 2 || f[0] != "herdr" {
		return ""
	}
	return strings.TrimPrefix(f[1], "v")
}

// call runs one herdr command with a short timeout, cancelled with the run;
// herdr answers on its local socket, a hang must not hold up the run. It
// returns stdout; stderr only explains a failure.
func (h herdrPane) call(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, h.bin, args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String() + " " + string(out))
		if msg == "" {
			msg = err.Error()
		}
		return "", errors.New(msg)
	}
	return string(out), nil
}

// herdrUsable checks what a resume needs from the host: herdr 0.9.5 or
// newer and sandboxai on PATH (herdr resumes with that one). It returns the
// version, the sandboxai on PATH, and the problem lines if one is missing.
func herdrUsable(ctx context.Context, h herdrPane, lookPath func(string) (string, error)) (version, onPath string, problem []string) {
	out, err := h.call(ctx, "--version")
	if err != nil {
		return "", "", []string{"herdr --version: " + err.Error()}
	}
	v := herdrVersion(out)
	if v == "" || platform.VersionLess(v, herdrMinVersion) {
		shown := v
		if v == "" {
			shown = "of unknown version (" + strings.TrimSpace(out) + ")"
		}
		return v, "", []string{fmt.Sprintf("herdr %s: it must be %s or newer, the first tested with sandboxai's resume report", shown, herdrMinVersion),
			"fix: update herdr (Homebrew: brew upgrade herdr; otherwise herdr update)"}
	}
	onPath, err = lookPath("sandboxai")
	if err != nil {
		return v, "", []string{"herdr resumes with `sandboxai`, which is not on PATH; fix: install sandboxai on PATH"}
	}
	return v, onPath, nil
}

// herdrCheck checks, before the run, that herdr can take this run's resume
// command (argv, from resumeArgv). It returns whether to report it (see
// herdrReport) and a warning when herdr cannot resume this pane, or would
// resume it with another sandboxai than this one (self; "" when unknown, not
// compared). hidden (backend.NewSession): herdr cannot see the sandboxed
// agent, so it cannot resume it. It never stops the run.
func herdrCheck(ctx context.Context, h herdrPane, argv []string, self string, lookPath func(string) (string, error), hidden bool) (bool, []string) {
	if hidden {
		return false, []string{herdrHidden}
	}
	_, onPath, problem := herdrUsable(ctx, h, lookPath)
	if problem != nil {
		return false, append([]string{herdrCant}, problem...)
	}
	if err := herdrCheckArgv(argv); err != nil {
		return false, []string{herdrCant, err.Error()}
	}
	if self != "" && !samePath(onPath, self) {
		return true, []string{"after a herdr restart, herdr resumes this pane with " + onPath + ", not with this " + self + " (F14)",
			"an older sandboxai may not know this run's flags; fix: install this build on PATH"}
	}
	return true, nil
}

const (
	herdrCant   = "herdr cannot resume this sandboxed pane after a restart (F14)"
	herdrHidden = "herdr does not resume sandboxed panes after a restart on Linux and WSL2 and shows no state for them: srt runs the agent in a session of its own, which herdr does not see (F14)"
)

// How often and how long herdrReport retries until herdr sees Claude.
var (
	herdrRetry = 500 * time.Millisecond
	herdrWait  = time.Minute
)

// herdrReport tells herdr to resume this Claude session inside the sandbox
// with argv. It reports only the session (report-agent-session): with
// report-agent sandboxai would hold the pane's state, and herdr would show
// that instead of the working/idle/blocked it reads from Claude's screen.
// Without holding the pane, herdr takes the resume command only once it
// sees Claude running there (it answers resume_not_accepted before), so
// this retries until then (herdrReportAsync), on any error (a busy herdr
// times out), for herdrWait at most. It stops with ctx. No --seq: one
// reporter per pane, and the release comes only after the report stopped.
func herdrReport(ctx context.Context, h herdrPane, argv []string) error {
	args := append([]string{"pane", "report-agent-session", h.id, "--source", herdrSource, "--agent", herdrAgent, "--"}, argv...)
	deadline := time.Now().Add(herdrWait)
	for {
		_, err := h.call(ctx, args...)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			return errors.New("herdr pane report-agent-session: " + err.Error())
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(herdrRetry):
		}
	}
}

// herdrReportAsync runs herdrReport beside the agent. The returned stop
// ends it (the run is over) and returns its error.
func herdrReportAsync(ctx context.Context, h herdrPane, argv []string) (stop func() error) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- herdrReport(ctx, h, argv) }()
	return func() error { cancel(); return <-done }
}

// doctorNote is one doctor line: status (ok, info, warn) and detail.
type doctorNote struct{ status, detail string }

// herdrDoctor is doctor's herdr section (F14): whether a herdr restart can
// resume sandboxed Claude panes. Nil when herdr is neither installed nor
// running this. hidden: backend.NewSession (see herdrCheck).
func herdrDoctor(ctx context.Context, getenv func(string) string, self string, lookPath func(string) (string, error), hidden bool) []doctorNote {
	h, in := herdrFromEnv(getenv)
	if !in {
		bin, err := lookPath("herdr")
		if err != nil {
			return nil
		}
		h = herdrPane{bin: bin}
	}
	if hidden {
		return []doctorNote{{"info", strings.TrimSuffix(herdrHidden, " (F14)") + "; needs a herdr change (F14)"}}
	}
	v, onPath, problem := herdrUsable(ctx, h, lookPath)
	if problem != nil {
		return []doctorNote{{"warn", "sandboxed Claude panes are not resumed after a herdr restart: " + strings.Join(problem, "; ")}}
	}
	notes := []doctorNote{{"ok", v + " (resumes sandboxed Claude panes inside after a restart)"}}
	if self != "" && !samePath(onPath, self) {
		notes = append(notes, doctorNote{"warn", "herdr resumes with " + onPath + ", not with this " + self + ": an older sandboxai may not know newer flags; fix: install this build on PATH"})
	}
	return notes
}

// samePath reports whether a and b name the same file (through links).
func samePath(a, b string) bool {
	ra, errA := filepath.EvalSymlinks(a)
	rb, errB := filepath.EvalSymlinks(b)
	return errA == nil && errB == nil && ra == rb
}

// herdrRelease drops the resume command, so herdr does not bring back a
// session the user closed (exit 0) or one that never started. Safe when
// nothing was reported.
func herdrRelease(h herdrPane) {
	if _, err := h.call(context.Background(), "pane", "release-agent", h.id, "--source", herdrSource, "--agent", herdrAgent); err != nil {
		platform.Warn(os.Stderr, "herdr pane release-agent: "+err.Error(),
			"after a herdr restart this pane may resume the session you just closed")
	}
}
