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
// never gets the socket (it could drive herdr). Resume commands need herdr
// 0.9.2 or later.

const (
	herdrMinVersion = "0.9.2"
	herdrSource     = "sandboxai" // the integration's ID; never "herdr:..."
	// herdr sees claude running in the pane and keeps (saves) a resume
	// command only under the agent it detects; under "sandboxai" it was
	// dropped (2026-11-24, herdr 0.9.5). No --agent-session-id: with label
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

// herdrUsable checks what a resume needs from the host: herdr 0.9.2 or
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
		return v, "", []string{fmt.Sprintf("herdr %s: it must be %s or newer, the first to take a resume command", shown, herdrMinVersion),
			"fix: update herdr (Homebrew: brew upgrade herdr; otherwise herdr update)"}
	}
	onPath, err = lookPath("sandboxai")
	if err != nil {
		return v, "", []string{"herdr resumes with `sandboxai`, which is not on PATH; fix: install sandboxai on PATH"}
	}
	return v, onPath, nil
}

// herdrReport tells herdr to resume this Claude session inside the sandbox
// with argv (resumeArgv). It returns whether the pane was reported (to
// release it later) and a warning when herdr cannot resume this pane, or
// would resume it with another sandboxai than this one (self; "" when
// unknown, not compared). It never
// stops the run.
func herdrReport(ctx context.Context, h herdrPane, argv []string, self string, lookPath func(string) (string, error)) (bool, []string) {
	cant := "herdr cannot resume this sandboxed pane after a restart (F14)"
	_, onPath, problem := herdrUsable(ctx, h, lookPath)
	if problem != nil {
		return false, append([]string{cant}, problem...)
	}
	if err := herdrCheckArgv(argv); err != nil {
		return false, []string{cant, err.Error()}
	}
	args := append([]string{"pane", "report-agent", h.id, "--source", herdrSource, "--agent", herdrAgent,
		"--state", "unknown", "--"}, argv...)
	if _, err := h.call(ctx, args...); err != nil {
		return false, []string{cant, "herdr pane report-agent: " + err.Error()}
	}
	if self != "" && !samePath(onPath, self) {
		return true, []string{"after a herdr restart, herdr resumes this pane with " + onPath + ", not with this " + self + " (F14)",
			"an older sandboxai may not know this run's flags; fix: install this build on PATH"}
	}
	return true, nil
}

// doctorNote is one doctor line: status (ok, info, warn) and detail.
type doctorNote struct{ status, detail string }

// herdrDoctor is doctor's herdr section (F14): whether a herdr restart can
// resume sandboxed Claude panes. Nil when herdr is neither installed nor
// running this.
func herdrDoctor(ctx context.Context, getenv func(string) string, self string, lookPath func(string) (string, error)) []doctorNote {
	h, in := herdrFromEnv(getenv)
	if !in {
		bin, err := lookPath("herdr")
		if err != nil {
			return nil
		}
		h = herdrPane{bin: bin}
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

// herdrRelease gives the pane back, so herdr does not bring back a session
// the user closed (exit 0) or one that never started.
func herdrRelease(h herdrPane) {
	if _, err := h.call(context.Background(), "pane", "release-agent", h.id, "--source", herdrSource, "--agent", herdrAgent); err != nil {
		platform.Warn(os.Stderr, "herdr pane release-agent: "+err.Error(),
			"after a herdr restart this pane may resume the session you just closed")
	}
}
