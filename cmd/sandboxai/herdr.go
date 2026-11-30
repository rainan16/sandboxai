package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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
// of its own (backend.NewSession), so herdr never sees Claude there: no
// working/idle state of its own, and herdr takes a resume command only from
// a reporter that holds the pane (herdr 0.9.5 source and an isolated herdr
// server, 2026-11-29). So there sandboxai holds the pane under its own label
// (herdrHoldAgent, herdrReport) and passes Claude's state (herdrRelay).

const (
	herdrMinVersion = "0.9.5"
	herdrSource     = "sandboxai" // the integration's ID; never "herdr:..."
	// Where herdr sees claude running in the pane (macOS), it keeps (saves)
	// a resume command only under the agent it detects; under "sandboxai" it
	// was dropped (2026-11-24, herdr 0.9.5), also with a hold under
	// "sandboxai" as on Linux, with or without a session report under
	// "claude" (2026-11-29). So macOS shows "claude" until herdr lets a
	// reporter keep its own label (F14). No --agent-session-id: with label
	// "claude", a session ID is all herdr would need for its own `claude
	// --resume ID` outside the sandbox; the ID is only in our command.
	herdrAgent = "claude"
	// herdrHoldAgent labels the pane sandboxai holds (Linux, WSL2). Not
	// "claude": herdr ignores a hold for an agent it saw exit in the pane
	// (recent_agent_process_exit; any earlier unsandboxed claude there) and
	// never clears that while it cannot see the sandboxed one. A label herdr
	// does not know is also cleared by herdr itself once the pane is back at
	// its shell (a crashed run), and never names the session as Claude's.
	herdrHoldAgent = "sandboxai"
	herdrMaxArgs   = 64 // herdr's limits on a resume command
	herdrMaxBytes  = 8 << 10
)

// herdrPane is the herdr pane this run is in.
type herdrPane struct {
	bin string // herdr binary that owns the pane
	id  string // pane ID
	// hold: herdr cannot see the sandboxed agent (backend.NewSession), so
	// sandboxai holds the pane (see herdrReport).
	hold bool
	// state: the file Claude's hooks write its state to (herdrHooks); ""
	// when sandboxai passes no state (macOS: herdr reads it itself).
	state string
}

// agent is the label sandboxai reports and releases the pane under.
func (h herdrPane) agent() string {
	if h.hold {
		return herdrHoldAgent
	}
	return herdrAgent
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

// herdrCheck (F14) checks, before the run, that herdr can take this run's resume
// command (argv, from resumeArgv). It returns whether to report it (see
// herdrReport) and a warning when herdr cannot resume this pane, or would
// resume it with another sandboxai than this one (self; "" when unknown, not
// compared). It never stops the run.
func herdrCheck(ctx context.Context, h herdrPane, argv []string, self string, lookPath func(string) (string, error)) (bool, []string) {
	_, onPath, problem := herdrUsable(ctx, h, lookPath)
	if problem != nil {
		return false, append([]string{herdrCant}, problem...)
	}
	if err := herdrCheckArgv(argv); err != nil {
		return false, []string{herdrCant, err.Error()}
	}
	if self != "" && !samePath(onPath, self) {
		return true, []string{"after a herdr restart, herdr resumes this pane with " + onPath + ", not with this " + self,
			"an older sandboxai may not know this run's flags; fix: install this build on PATH"}
	}
	return true, nil
}

// herdrCant leads the warnings when herdr cannot resume the pane (F14).
const herdrCant = "herdr cannot resume this sandboxed pane after a restart"

// How often and how long herdrReport retries (until herdr sees Claude).
var (
	herdrRetry = 500 * time.Millisecond
	herdrWait  = time.Minute
)

// herdrReportArgs is the herdr command that reports argv as the pane's
// resume command (see herdrReport). No --seq: one reporter per pane, and the
// release comes only after the report stopped.
func herdrReportArgs(h herdrPane, argv []string) []string {
	if h.hold {
		// One request: herdr takes the hold, then the resume command from
		// its holder.
		return herdrStateArgs(h, "unknown", argv)
	}
	args := []string{"pane", "report-agent-session", h.id, "--source", herdrSource, "--agent", h.agent()}
	return append(append(args, "--"), argv...)
}

// herdrStateArgs reports the held pane's state with its resume command
// (each report-agent replaces both).
func herdrStateArgs(h herdrPane, state string, argv []string) []string {
	args := []string{"pane", "report-agent", h.id, "--source", herdrSource, "--agent", h.agent(), "--state", state}
	return append(append(args, "--"), argv...)
}

// herdrReport tells herdr to resume this Claude session inside the sandbox
// with argv:
//   - macOS (no hold): only the session (report-agent-session). With
//     report-agent sandboxai would hold the pane's state, and herdr would
//     show that instead of the working/idle/blocked it reads from Claude's
//     screen. Without holding the pane, herdr takes the resume command only
//     once it sees Claude running there (resume_not_accepted before).
//   - Linux, WSL2 (h.hold): herdr never sees Claude, so sandboxai holds the
//     pane with state unknown and the command (report-agent); herdrRelay
//     then passes Claude's state.
//
// It retries on any error (a busy herdr times out) for herdrWait at most,
// beside the agent (herdrReportAsync), and stops with ctx.
func herdrReport(ctx context.Context, h herdrPane, argv []string) error {
	args := herdrReportArgs(h, argv)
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
			return fmt.Errorf("herdr pane %s: %v", args[1], err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(herdrRetry):
		}
	}
}

// herdrReportAsync runs herdrReport beside the agent, then, with a state
// file (h.state), herdrRelay. The returned stop ends it (the run is over)
// and returns its error.
func herdrReportAsync(ctx context.Context, h herdrPane, argv []string) (stop func() error) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		err := herdrReport(ctx, h, argv)
		if err == nil && h.state != "" {
			err = herdrRelay(ctx, h, argv)
		}
		done <- err
	}()
	return func() error { cancel(); return <-done }
}

// Linux, WSL2: herdr cannot see sandboxed Claude, so it has no
// working/idle/blocked state for the pane (no status color, no
// notifications). Claude's own herdr hook cannot pass it either: the
// sandbox has no herdr socket. So sandboxai adds hooks (herdrHooks) that
// write the state, one word, to a file in a folder of this run that is
// writable inside; herdrRelay passes a new word on from the host to herdr,
// for this pane only. The agent can write anything there, so the host takes
// only the three words: at worst it fakes its own pane's state.

// herdrPoll is how often herdrRelay reads the state file; after a failed
// report it waits herdrBackoff (herdr busy, restarted or gone).
var (
	herdrPoll    = 300 * time.Millisecond
	herdrBackoff = 5 * time.Second
)

// herdrHook is one Claude hook: event, matcher ("" all) and the state its
// hook writes. The events and states follow herdr's own Claude integration
// from before it read the state from the screen (herdr source,
// integration/targets.rs). Interrupting Claude (Esc) runs no hook: the
// state stays working until Claude's idle notice (idle_prompt, about a
// minute) or the next event.
type herdrHook struct{ event, matcher, state string }

var herdrHooks = []herdrHook{
	{"SessionStart", "", "idle"},
	{"UserPromptSubmit", "", "working"},
	{"PreToolUse", "^(?!AskUserQuestion$).*", "working"},
	{"PreToolUse", "^AskUserQuestion$", "blocked"}, // Claude asks the user
	{"PostToolUse", "", "working"},
	{"PermissionRequest", "", "blocked"},
	{"Notification", "permission_prompt|elicitation_dialog", "blocked"},
	{"Notification", "idle_prompt", "idle"},
	{"Stop", "", "idle"},
}

// herdrStates are the words herdrRelay passes on.
var herdrStates = []string{"idle", "working", "blocked"}

// herdrSettings is Claude's --settings value with the hooks that write the
// state to path (single-quoted for the hook's shell; path has no quote, see
// herdrWithHooks). Claude adds these hooks to those of its settings files.
func herdrSettings(path string) string {
	type cmd struct {
		Type    string `json:"type"`
		Command string `json:"command"`
		Timeout int    `json:"timeout"`
	}
	type group struct {
		Matcher string `json:"matcher,omitempty"`
		Hooks   []cmd  `json:"hooks"`
	}
	hooks := map[string][]group{}
	for _, h := range herdrHooks {
		hooks[h.event] = append(hooks[h.event], group{h.matcher, []cmd{{"command", "printf " + h.state + " > '" + path + "'", 5}}})
	}
	b, _ := json.Marshal(map[string]any{"hooks": hooks})
	return string(b)
}

// herdrWithHooks adds the state hooks (herdrSettings) to Claude's argv
// right after the program. ok is false, argv unchanged, when argv sets
// --settings itself (Claude takes one) or path holds a quote.
func herdrWithHooks(argv []string, path string) (out []string, ok bool) {
	if len(argv) == 0 || strings.ContainsAny(path, "'\\") {
		return argv, false
	}
	for _, a := range argv[1:] {
		if a == "--" {
			break
		}
		if a == "--settings" || strings.HasPrefix(a, "--settings=") {
			return argv, false
		}
	}
	out = append([]string{argv[0], "--settings", herdrSettings(path)}, argv[1:]...)
	return out, true
}

// herdrReadState returns the state in the file at path, "" when there is
// none: not a regular file (a link, a FIFO that would block), or not one of
// herdrStates (a write in progress, or anything the agent put there).
func herdrReadState(path string) string {
	f, err := openState(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	b := make([]byte, 16)
	n, _ := io.ReadFull(f, b)
	s := strings.TrimSpace(string(b[:n]))
	if !slices.Contains(herdrStates, s) {
		return ""
	}
	return s
}

// herdrRelay passes every new state in h.state to herdr (report-agent with
// the hold's label and resume command argv) until ctx ends. A failed report
// is tried again after herdrBackoff, without a message: the state is a
// convenience, the run goes on.
func herdrRelay(ctx context.Context, h herdrPane, argv []string) error {
	last := "unknown" // herdrReport's
	wait := herdrPoll
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		wait = herdrPoll
		s := herdrReadState(h.state)
		if s == "" || s == last {
			continue
		}
		if _, err := h.call(ctx, herdrStateArgs(h, s, argv)...); err != nil {
			wait = herdrBackoff
			continue
		}
		last = s
	}
}

// doctorNote is one doctor line: status (ok, info, warn) and detail.
type doctorNote struct{ status, detail string }

// herdrDoctor is doctor's herdr section (F14): whether a herdr restart can
// resume sandboxed Claude panes. Nil when herdr is neither installed nor
// running this. hold: backend.NewSession (see herdrReport).
func herdrDoctor(ctx context.Context, getenv func(string) string, self string, lookPath func(string) (string, error), hold bool) []doctorNote {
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
	if hold {
		notes = append(notes, doctorNote{"info", "herdr cannot see Claude in srt's own session, so the pane shows as sandboxai; Claude's working/idle/blocked state comes from Claude hooks sandboxai adds (none with your own --settings or hooks turned off)"})
	}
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

// herdrRelease drops the resume command (and the hold), so herdr does not
// bring back a session the user closed (exit 0) or one that never started.
// Safe when nothing was reported.
func herdrRelease(h herdrPane) {
	if _, err := h.call(context.Background(), "pane", "release-agent", h.id, "--source", herdrSource, "--agent", h.agent()); err != nil {
		platform.Warn(os.Stderr, "herdr pane release-agent: "+err.Error(),
			"after a herdr restart this pane may resume the session you just closed")
	}
}
