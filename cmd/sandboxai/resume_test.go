package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/rainan16/sandboxai/internal/policy"
)

const resumeID = "0caac1e4-0007-470c-9b8c-42ec8d876168"

// The hint names the run's own flags and the session; it stays quiet when
// Claude saved nothing or a --continue failed.
func TestClaudeResumeHint(t *testing.T) {
	saved := func(id string) bool { return id == resumeID }
	none := func(string) bool { return false }
	for _, c := range []struct {
		name  string
		flags []string
		s     policy.ClaudeSession
		saved func(string) bool
		code  int
		want  string // command in the hint; "" = no hint
	}{
		{"new session", nil, policy.ClaudeSession{ID: resumeID}, saved, 0, "sandboxai run claude --resume " + resumeID},
		{"non-zero exit keeps an exact ID", nil, policy.ClaudeSession{ID: resumeID}, saved, 1, "sandboxai run claude --resume " + resumeID},
		{"run flags kept and quoted", []string{"--strict", "--allow-net", "*.gitlab.com", "--allow-read=/a b"}, policy.ClaudeSession{ID: resumeID}, saved,
			0, "sandboxai run --strict --allow-net '*.gitlab.com' '--allow-read=/a b' claude --resume " + resumeID},
		{"quit before the first message", nil, policy.ClaudeSession{ID: resumeID}, none, 0, ""},
		{"continue", []string{"-v"}, policy.ClaudeSession{Continue: true}, none, 0, "sandboxai run -v claude --continue"},
		{"failed continue", nil, policy.ClaudeSession{Continue: true}, none, 1, ""},
		{"print run", nil, policy.ClaudeSession{}, saved, 0, ""},
	} {
		got := claudeResumeHint(c.flags, c.s, c.saved, c.code)
		if c.want == "" {
			if got != "" {
				t.Errorf("%s: unexpected hint %q", c.name, got)
			}
			continue
		}
		if !strings.Contains(got, ": "+c.want+"\n") || !strings.Contains(got, "without the sandbox") {
			t.Errorf("%s: got %q, want command %q", c.name, got, c.want)
		}
	}
}

func TestRunFlags(t *testing.T) {
	for _, c := range []struct{ args, cmd, want []string }{
		{[]string{"-v", "claude", "-c"}, []string{"claude", "-c"}, []string{"-v"}},
		{[]string{"-v", "--", "claude"}, []string{"claude"}, []string{"-v"}},
		{[]string{"--strict"}, nil, []string{"--strict"}},
		{nil, nil, nil},
	} {
		if got := runFlags(c.args, c.cmd); !slices.Equal(got, c.want) {
			t.Errorf("%q: got %q, want %q", c.args, got, c.want)
		}
	}
}

func TestShellWord(t *testing.T) {
	for in, want := range map[string]string{
		"--strict": "--strict", "gitlab.com": "gitlab.com", "/a/b": "/a/b",
		"*.x.com": "'*.x.com'", "a b": "'a b'", "it's": `'it'\''s'`, "": "''", "$HOME": "'$HOME'",
	} {
		if got := shellWord(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
