package policy

import (
	"crypto/rand"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Claude Code ends an interactive session with "claude --resume ID", which
// starts Claude outside the sandbox (F53). The claude preset gives every new
// session an ID of its own (--session-id), so sandboxai can print a resume
// command that stays inside after Claude's line.

// ClaudeSession is what to resume after an interactive Claude run.
type ClaudeSession struct {
	ID       string // exact session ID; "" when unknown
	Continue bool   // ID unknown: resume the folder's latest session (--continue)
}

// claudeArgs are Claude's session flags in argv, before any "--".
type claudeArgs struct {
	sessionID string // --session-id
	resume    bool   // -r / --resume, with or without a value
	resumeID  string // its value, if given
	cont      bool   // -c / --continue
	other     bool   // --from-pr, --teleport: resume modes that take no --session-id
	fork      bool   // --fork-session
	bg        bool   // --bg: Claude returns while the session runs on
}

// claudeSession reports a session run: not a subcommand, -p or --bg.
func claudeSession(argv []string) bool {
	return len(argv) > 0 && !claudeSubcommand(argv) && !claudePrint(argv) && !scanClaudeArgs(argv).bg
}

// claudeSubcommand reports a subcommand (claude mcp, claude doctor, ...).
func claudeSubcommand(argv []string) bool {
	return len(argv) > 1 && slices.Contains(claudeSubcommands, argv[1])
}

// scanClaudeArgs reads the session flags. -r/--resume, --from-pr and
// --teleport take an optional value: the next word unless it starts with "-".
func scanClaudeArgs(argv []string) claudeArgs {
	var c claudeArgs
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "--":
			return c
		case a == "--session-id" && i+1 < len(argv):
			i++
			c.sessionID = argv[i]
		case strings.HasPrefix(a, "--session-id="):
			c.sessionID = strings.TrimPrefix(a, "--session-id=")
		case a == "-r" || a == "--resume":
			c.resume = true
			if i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "-") {
				i++
				c.resumeID = argv[i]
			}
		case strings.HasPrefix(a, "--resume="):
			c.resume, c.resumeID = true, strings.TrimPrefix(a, "--resume=")
		case a == "--from-pr" || a == "--teleport":
			c.other = true
			if i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "-") {
				i++
			}
		case strings.HasPrefix(a, "--from-pr=") || strings.HasPrefix(a, "--teleport="):
			c.other = true
		case a == "-c" || a == "--continue":
			c.cont = true
		case a == "--bg" || a == "--background":
			c.bg = true
		case a == "--fork-session":
			c.fork = true
		}
	}
	return c
}

// addClaudeSessionID gives a session run without an ID of its own one from
// newID. Claude takes --session-id with --resume/--continue only together
// with --fork-session (then it names the fork), so a plain resume is left
// alone: it keeps its ID. --from-pr and --teleport never get one.
func addClaudeSessionID(argv []string, newID func() string) []string {
	if !claudeSession(argv) {
		return argv
	}
	c := scanClaudeArgs(argv)
	if c.sessionID != "" || c.other || (c.resume || c.cont) && !c.fork {
		return argv
	}
	return slices.Concat(argv[:1], []string{"--session-id", newID()}, argv[1:])
}

var uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// ClaudeResume reads what an interactive run of the final Claude argv (after
// ApplyAgent) can be resumed with. Zero for subcommands, -p and --bg runs.
func ClaudeResume(argv []string) ClaudeSession {
	if !claudeSession(argv) {
		return ClaudeSession{}
	}
	c := scanClaudeArgs(argv)
	switch {
	case c.sessionID != "":
		return ClaudeSession{ID: c.sessionID}
	case c.resume && uuidRE.MatchString(c.resumeID):
		return ClaudeSession{ID: c.resumeID}
	case c.resume || c.cont || c.other:
		// A name, a picker search, --continue, a PR or teleport session:
		// the session just used is the folder's latest.
		return ClaudeSession{Continue: true}
	}
	return ClaudeSession{}
}

// ClaudeSessionSaved reports whether Claude saved session id under home
// (CLAUDE_CONFIG_DIR is ~/.claude inside too). Claude saves nothing when the
// user quits before the first message.
func ClaudeSessionSaved(home, id string) bool {
	if !uuidRE.MatchString(id) {
		return false
	}
	m, _ := filepath.Glob(filepath.Join(home, ".claude", "projects", "*", id+".jsonl"))
	return len(m) > 0
}

// newUUID is a random (version 4) UUID.
func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails (crypto/rand docs)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
