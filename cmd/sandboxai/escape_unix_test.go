//go:build !windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The tool check must name exactly the missing tools and exit 0, so a
// missing nc, or one without -U, stops the escape tests instead of passing
// them as blocked.
func TestMissingToolsProbe(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	grep, err := exec.LookPath("grep")
	if err != nil {
		t.Skip("no grep")
	}
	for _, c := range []struct {
		name string
		help string // nc -h output; "" = no nc
		want []string
	}{
		{"no nc", "", []string{"nc", "curl", "no-such-tool-x"}},
		{"OpenBSD nc", "-U\t\tUse UNIX domain socket", []string{"curl", "no-such-tool-x"}},
		{"GNU nc", "-z\tzero-I/O mode", []string{"curl", "no-such-tool-x", "nc-with-unix-sockets"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			bin := t.TempDir()
			if err := os.Symlink(grep, filepath.Join(bin, "grep")); err != nil {
				t.Fatal(err)
			}
			if c.help != "" {
				script := "#!" + sh + "\necho '" + c.help + "' >&2\nexit 1\n"
				if err := os.WriteFile(filepath.Join(bin, "nc"), []byte(script), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command(sh, "-c", missingToolsProbe([]string{"nc", "curl", "no-such-tool-x"}))
			cmd.Env = []string{"PATH=" + bin}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("probe failed: %v: %s", err, out)
			}
			if got := strings.Fields(string(out)); !slices.Equal(got, c.want) {
				t.Errorf("missing = %q, want %q", got, c.want)
			}
		})
	}
}
