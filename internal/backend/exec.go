package backend

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// sandboxEnv keeps only the variables the policy allows, then adds the
// session's proxy/base-URL/placeholder variables. Real secrets never appear here.
func sandboxEnv(s *Session) []string {
	override := map[string]bool{}
	for _, kv := range s.Env {
		k, _, _ := strings.Cut(kv, "=")
		override[k] = true
	}
	secret := map[string]bool{}
	for _, r := range s.Policy.Network.Routes {
		secret[r.SecretFrom] = true
	}
	var env []string
	for _, k := range s.Policy.Env {
		if override[k] || secret[k] {
			continue // never pass a real credential, even if listed
		}
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return append(env, s.Env...)
}

// stopGrace is how long a cancelled command gets between SIGTERM and SIGKILL.
const stopGrace = 5 * time.Second

// runCmd runs a prepared command attached to the terminal and returns its
// exit code; started gets its pid once it runs.
func runCmd(ctx context.Context, name string, args []string, s *Session, started ...func(pid int)) (int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if s.Stdout != nil {
		cmd.Stdin, cmd.Stdout = nil, s.Stdout
	}
	if s.Stderr != nil {
		cmd.Stderr = s.Stderr
	}
	cmd.Dir = s.Policy.Workdir
	cmd.Env = sandboxEnv(s)
	// On cancel, let srt stop the sandboxed command and clean up; kill only
	// if it is still there after the grace period.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = stopGrace
	err := cmd.Start()
	if err == nil {
		for _, f := range started {
			f(cmd.Process.Pid)
		}
		err = cmd.Wait()
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	if err != nil {
		return 1, err
	}
	return 0, nil
}
