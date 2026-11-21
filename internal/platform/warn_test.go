package platform

import (
	"strings"
	"testing"
)

// A warning off a terminal is plain text: no color codes in logs or pipes.
func TestWarnPlain(t *testing.T) {
	var b strings.Builder
	Warn(&b, "first", "second")
	if got, want := b.String(), "sandboxai: warning: first\n  second\n"; got != want {
		t.Errorf("Warn = %q, want %q", got, want)
	}
}
