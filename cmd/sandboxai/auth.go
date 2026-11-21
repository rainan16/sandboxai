package main

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/rainan16/sandboxai/internal/platform"
	"github.com/rainan16/sandboxai/internal/policy"
	"github.com/rainan16/sandboxai/internal/session"
)

// signInWarn: warn this long before the Claude sign-in ends (Claude Code's
// own warning starts 3 days before).
const signInWarn = 3 * 24 * time.Hour

// readClaudeLogin and loadClaudeToken read the host login and the saved
// token. Variables so tests do not touch them.
var (
	readClaudeLogin = session.CurrentClaudeLogin
	loadClaudeToken = session.LoadClaudeToken
)

// tokenRenew: warn this long before the saved token's year ends.
const tokenRenew = 30 * 24 * time.Hour

type authNote struct {
	warn bool
	text string
}

// claudeAuth describes the host credential the claude preset injects, for
// the run banner and doctor. With readSecrets false (dry run) neither the
// login nor the saved token is read, so their expiry is not known.
func claudeAuth(now time.Time, readSecrets bool) []authNote {
	var out []authNote
	note := func(warn bool, format string, a ...any) { out = append(out, authNote{warn, fmt.Sprintf(format, a...)}) }
	switch policy.ClaudeCredential() {
	case policy.ClaudeAPIKey:
		note(false, "ANTHROPIC_API_KEY from the host: the proxy injects it, the agent never sees it")
	case policy.ClaudeSetupToken:
		note(false, "CLAUDE_CODE_OAUTH_TOKEN from the host (`claude setup-token`): the proxy injects it, the agent never sees it")
	case policy.ClaudeSavedToken:
		if !readSecrets {
			note(false, "saved Claude token (`sandboxai login claude`; expiry checked at start)")
			break
		}
		t, err := loadClaudeToken()
		switch {
		case err != nil:
			note(true, "%v", err)
		case now.After(t.Expires()):
			note(true, "the saved Claude token (made %s) has expired: run `sandboxai login claude` again (or `sandboxai logout claude` to use the host login)", t.Created.Local().Format("2006-01-02"))
		default:
			note(false, "saved Claude token (`sandboxai login claude`), valid until about %s: the proxy injects it, the agent never sees it", t.Expires().Local().Format("2006-01-02"))
			if t.Expires().Sub(now) < tokenRenew {
				note(true, "the saved Claude token ends about %s: run `sandboxai login claude` again", t.Expires().Local().Format("2006-01-02"))
			}
		}
	default:
		if !readSecrets {
			note(false, "Claude login from the host (expiry checked at start)")
			break
		}
		l, err := readClaudeLogin()
		switch {
		case err != nil:
			note(true, "%v", err)
		case l.Expires.IsZero():
			note(false, "Claude login from the host")
		case now.After(l.Expires):
			note(true, "the Claude login on the host expired at %s: run `claude` on the host to renew it; %s", when(l.Expires, now), session.ClaudeLongLived)
		default:
			note(false, "Claude login from the host, valid until %s; renewed only when `claude` runs on the host (%s)", when(l.Expires, now), session.ClaudeLongLived)
		}
		if err == nil && !l.SignInEnds.IsZero() && l.SignInEnds.Sub(now) < signInWarn {
			verb := "ends"
			if now.After(l.SignInEnds) {
				verb = "ended"
			}
			note(true, "the Claude sign-in on the host %s at %s: run `claude auth login` on the host", verb, when(l.SignInEnds, now))
		}
	}
	for _, k := range []string{"ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN"} {
		if os.Getenv(k) != "" {
			note(false, "%s on the host is not used: the claude preset talks to api.anthropic.com", k)
		}
	}
	return out
}

// printClaudeAuth writes the notes to the run banner; warnings always show.
func printClaudeAuth(info io.Writer, notes []authNote) {
	for _, n := range notes {
		if n.warn {
			platform.Warn(os.Stderr, n.text)
		} else {
			fmt.Fprintln(info, "sandboxai: "+n.text)
		}
	}
}

// when formats t for a note: the time of day if it is today, else the date too.
func when(t, now time.Time) string {
	t = t.In(now.Location())
	if y, m, d := t.Date(); y == now.Year() && m == now.Month() && d == now.Day() {
		return t.Format("15:04")
	}
	return t.Format("Jan 2 15:04")
}
