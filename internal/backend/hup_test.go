//go:build linux

package backend

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The preload turns SIGHUP into SIGTERM (srt's cleanup path) and hands the
// command the NODE_OPTIONS it had without it (F57).
func TestHupPreload(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not found")
	}
	for _, orig := range []string{"", "--no-warnings"} {
		dir := filepath.Join(t.TempDir(), `a "b`)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		var env []string
		if orig != "" {
			env = []string{"NODE_OPTIONS=" + orig}
		}
		add, err := hupPreload(dir, env)
		if err != nil {
			t.Fatal(err)
		}
		// Prints the env a child gets, then waits for a signal like srt does.
		script := `const {execSync} = require('child_process');
process.on('SIGTERM', () => { console.log('term'); process.exit(0); });
console.log('child=' + execSync('printenv NODE_OPTIONS ` + hupOrigEnv + ` || true').toString().trim());
setTimeout(() => {}, 10000);`
		cmd := exec.Command(node, "-e", script)
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, add...)
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		r := bufio.NewReader(out)
		first, _ := r.ReadString('\n')
		_ = cmd.Process.Signal(syscall.SIGHUP)
		timer := time.AfterFunc(5*time.Second, func() { _ = cmd.Process.Kill() })
		rest, _ := io.ReadAll(r)
		timer.Stop()
		_ = cmd.Wait()
		got := first + string(rest)
		if want := "child=" + orig; !strings.Contains(got, want+"\n") {
			t.Errorf("NODE_OPTIONS=%q: output %q, want %q (the command's own env)", orig, got, want)
		}
		if !strings.Contains(got, "term") {
			t.Errorf("NODE_OPTIONS=%q: output %q, want SIGHUP handled as SIGTERM", orig, got)
		}
	}
}
