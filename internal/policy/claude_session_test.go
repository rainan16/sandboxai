package policy

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const (
	testID  = "0caac1e4-0007-470c-9b8c-42ec8d876168"
	otherID = "83887a83-8859-48dc-bd52-b388eaf76a5c"
)

// A new session gets its own ID; a plain resume keeps its ID (Claude refuses
// --session-id there), a fork gets the new one; --from-pr, --teleport,
// subcommands, -p, --bg and words after "--" are left alone.
func TestAddClaudeSessionID(t *testing.T) {
	newID := func() string { return testID }
	add := func(rest ...string) []string { return slices.Concat([]string{"claude", "--session-id", testID}, rest) }
	for _, c := range []struct{ in, want []string }{
		{[]string{"claude"}, add()},
		{[]string{"claude", "fix it"}, add("fix it")},
		{[]string{"claude", "--model", "opus"}, add("--model", "opus")},
		{[]string{"claude", "--", "--resume"}, add("--", "--resume")},
		{[]string{"claude", "-p", "hi"}, []string{"claude", "-p", "hi"}},
		{[]string{"claude", "--print", "hi"}, []string{"claude", "--print", "hi"}},
		{[]string{"claude", "mcp", "list"}, []string{"claude", "mcp", "list"}},
		{[]string{"claude", "--session-id", otherID}, []string{"claude", "--session-id", otherID}},
		{[]string{"claude", "--session-id=" + otherID}, []string{"claude", "--session-id=" + otherID}},
		{[]string{"claude", "--resume", otherID}, []string{"claude", "--resume", otherID}},
		{[]string{"claude", "-r"}, []string{"claude", "-r"}},
		{[]string{"claude", "--resume=name"}, []string{"claude", "--resume=name"}},
		{[]string{"claude", "-c"}, []string{"claude", "-c"}},
		{[]string{"claude", "--continue", "go on"}, []string{"claude", "--continue", "go on"}},
		{[]string{"claude", "--resume", otherID, "--fork-session"}, add("--resume", otherID, "--fork-session")},
		{[]string{"claude", "-c", "--fork-session"}, add("-c", "--fork-session")},
		{[]string{"claude", "--from-pr", "123"}, []string{"claude", "--from-pr", "123"}},
		{[]string{"claude", "--from-pr=123", "--fork-session"}, []string{"claude", "--from-pr=123", "--fork-session"}},
		{[]string{"claude", "--teleport"}, []string{"claude", "--teleport"}},
		{[]string{"claude", "--bg", "fix it"}, []string{"claude", "--bg", "fix it"}},
		{[]string{"claude", "--background"}, []string{"claude", "--background"}},
	} {
		if got := addClaudeSessionID(c.in, newID); !slices.Equal(got, c.want) {
			t.Errorf("%q: got %q, want %q", c.in, got, c.want)
		}
	}
}

// The resume target of the final argv: the exact ID when known, else the
// folder's latest session; nothing for subcommands and -p.
func TestClaudeResume(t *testing.T) {
	id := ClaudeSession{ID: testID}
	cont := ClaudeSession{Continue: true}
	for _, c := range []struct {
		in   []string
		want ClaudeSession
	}{
		{[]string{"claude", "--session-id", testID, "--append-system-prompt", "NOTE"}, id},
		{[]string{"claude", "--session-id=" + testID}, id},
		{[]string{"claude", "--session-id", testID, "--resume", otherID, "--fork-session"}, id},
		{[]string{"claude", "--resume", testID}, id},
		{[]string{"claude", "-r", testID}, id},
		{[]string{"claude", "--resume=" + testID}, id},
		{[]string{"claude", "--resume", "my-session"}, cont},
		{[]string{"claude", "-r"}, cont},
		{[]string{"claude", "-r", "--model", "opus"}, cont},
		{[]string{"claude", "-c"}, cont},
		{[]string{"claude", "--continue"}, cont},
		{[]string{"claude", "--from-pr", "123"}, cont},
		{[]string{"claude", "--teleport", testID}, cont},
		{[]string{"claude", "--session-id", testID, "--bg"}, ClaudeSession{}},
		{[]string{"claude"}, ClaudeSession{}},
		{[]string{"claude", "--", "--continue"}, ClaudeSession{}},
		{[]string{"claude", "--session-id", testID, "-p", "hi"}, ClaudeSession{}},
		{[]string{"claude", "mcp", "list"}, ClaudeSession{}},
		{nil, ClaudeSession{}},
	} {
		if got := ClaudeResume(c.in); got != c.want {
			t.Errorf("%q: got %+v, want %+v", c.in, got, c.want)
		}
	}
}

// The preset adds the ID, and ClaudeResume reads it back from the final argv
// (after the sandbox note went in).
func TestClaudePresetSessionRoundTrip(t *testing.T) {
	argv := appendClaudePrompt(nil, "", addClaudeSessionID([]string{"claude", "hi"}, newUUID), "NOTE")
	s := ClaudeResume(argv)
	if !uuidRE.MatchString(s.ID) || s.Continue {
		t.Fatalf("got %+v from %q", s, argv)
	}
}

func TestClaudeSessionSaved(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".claude", "projects", "-work-proj")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, testID+".jsonl"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !ClaudeSessionSaved(home, testID) {
		t.Error("saved session not found")
	}
	for _, id := range []string{otherID, "*", "../" + testID, ""} {
		if ClaudeSessionSaved(home, id) {
			t.Errorf("%q reported as saved", id)
		}
	}
}

func TestNewUUID(t *testing.T) {
	a, b := newUUID(), newUUID()
	if !uuidRE.MatchString(a) || a == b {
		t.Fatalf("got %q, %q", a, b)
	}
	if a[14] != '4' || !slices.Contains([]byte("89ab"), a[19]) {
		t.Errorf("%q is not a version 4 UUID", a)
	}
}
