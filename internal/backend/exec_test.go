//go:build unix

package backend

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/rainan16/sandboxai/internal/policy"
)

// A cancelled run gets SIGTERM first, so srt can stop the command and clean up.
func TestRunCmdCancelSendsSIGTERM(t *testing.T) {
	s := &Session{Policy: policy.Policy{Workdir: t.TempDir(), Env: []string{"PATH"}}, Stdout: io.Discard, Stderr: io.Discard}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	code, err := runCmd(ctx, "/bin/sh", []string{"-c", `trap 'kill $!; exit 7' TERM; sleep 10 & wait`}, s)
	if err != nil {
		t.Fatal(err)
	}
	if code != 7 {
		t.Errorf("exit code %d, want 7 (TERM trap)", code)
	}
	if d := time.Since(start); d > stopGrace {
		t.Errorf("took %v, want the TERM to end it before the grace period", d)
	}
}
