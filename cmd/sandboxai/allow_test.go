package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/rainan16/sandboxai/internal/policy"
)

// `allow` refuses secret env names but can still remove one saved earlier.
func TestAllowEnvSecret(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devnull.Close()
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = devnull, devnull
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()

	if code := cmdAllow([]string{"env", "GITHUB_TOKEN"}); code == 0 {
		t.Error("allow env GITHUB_TOKEN: exit code 0, want non-zero")
	}
	path, _ := policy.ConfigPath()
	if err := (policy.Config{Env: []string{"GITHUB_TOKEN", "FOO"}}).Save(path); err != nil {
		t.Fatal(err)
	}
	if code := cmdAllow([]string{"rm", "env", "GITHUB_TOKEN"}); code != 0 {
		t.Fatalf("allow rm: exit code %d", code)
	}
	cfg, err := policy.LoadConfig(path)
	if err != nil || !slices.Equal(cfg.Env, []string{"FOO"}) {
		t.Errorf("after rm: %v, env %v", err, cfg.Env)
	}
}

// `strict on|off` and `allow [rm] web-search` round-trip through the config.
func TestStrictAndWebSearch(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devnull.Close()
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = devnull, devnull
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()

	path, _ := policy.ConfigPath()
	load := func() policy.Config {
		cfg, err := policy.LoadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	if cmdStrict([]string{"on"}) != 0 || cmdAllow([]string{"web-search"}) != 0 {
		t.Fatal("strict on / allow web-search failed")
	}
	if c := load(); !c.Strict || !c.AllowWebSearch {
		t.Errorf("after on: %+v", c)
	}
	if cmdStrict([]string{"off"}) != 0 || cmdAllow([]string{"rm", "web-search"}) != 0 {
		t.Fatal("strict off / allow rm web-search failed")
	}
	if c := load(); c.Strict || c.AllowWebSearch {
		t.Errorf("after off: %+v", c)
	}
	if runtime.GOOS == "linux" {
		// Refused on Linux: saved, it would make every run refuse (gap P6).
		if cmdAllow([]string{"local-ports"}) == 0 || load().AllowLocalPorts {
			t.Error("allow local-ports: not refused on Linux")
		}
	} else {
		if cmdAllow([]string{"local-ports"}) != 0 || !load().AllowLocalPorts {
			t.Error("allow local-ports not saved")
		}
		if cmdAllow([]string{"rm", "local-ports"}) != 0 || load().AllowLocalPorts {
			t.Error("allow rm local-ports not saved")
		}
	}
	if cmdStrict([]string{"maybe"}) == 0 {
		t.Error("strict maybe: exit code 0")
	}
}

// One invalid value saves and reports nothing; `rm` of an unknown entry
// leaves the file alone and exits non-zero.
func TestAllowAllOrNothing(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	out, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = out, out
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()

	path, _ := policy.ConfigPath()
	if code := cmdAllow([]string{"net", "ok.example.com", "*"}); code == 0 {
		t.Error("allow net with an invalid value: exit code 0")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("config written despite an invalid value: %v", err)
	}
	if b, _ := os.ReadFile(out.Name()); strings.Contains(string(b), "added") {
		t.Errorf("reported %q before failing", b)
	}

	// Hand-written bytes: any rewrite by Save changes them.
	saved := []byte(`{"allow_net":["OK.example.com"]}`) // older releases kept the case
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"rm", "net", "nope.example.com"},
		{"rm", "net", "ok.example.com", "nope.example.com"}, // all or nothing
		{"net", "ok.example.com"},                           // already saved
	} {
		code := cmdAllow(args)
		if want := args[0] != "rm"; (code == 0) != want {
			t.Errorf("allow %v: exit code %d", args, code)
		}
		if b, _ := os.ReadFile(path); !bytes.Equal(b, saved) {
			t.Errorf("allow %v rewrote the config: %s", args, b)
		}
	}
	if code := cmdAllow([]string{"rm", "net", "OK.example.com", "ok.example.com"}); code != 0 {
		t.Errorf("allow rm with a repeated value in another case: exit code %d", code)
	}
	if cfg, err := policy.LoadConfig(path); err != nil || len(cfg.AllowNet) != 0 {
		t.Errorf("after rm: %v, %v", err, cfg.AllowNet)
	}
}

// rm removes a saved entry that is not in normalized form (hand-edited or an
// older release), typed as Config.Validate's hint names it or normalized.
func TestAllowRmUnnormalized(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = devNull, devNull
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()

	path, _ := policy.ConfigPath()
	dir := filepath.Join(t.TempDir(), "proj")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"rm", "git", "GitHub.com/o"},          // as the hint names it
		{"rm", "git", "https://github.com/o/"}, // any form that normalizes the same
		{"rm", "write", dir + "/"},
		{"rm", "write", dir},
	} {
		saved := `{"allow_git":["GitHub.com/o"],"allow_write":["` + dir + `/"]}`
		if err := os.WriteFile(path, []byte(saved), 0o600); err != nil {
			t.Fatal(err)
		}
		if code := cmdAllow(args); code != 0 {
			t.Errorf("allow %v: exit code %d", args, code)
		}
		cfg, err := policy.ReadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		if l, _ := cfg.List(args[1]); len(*l) != 0 {
			t.Errorf("allow %v: left %v", args, *l)
		}
	}
}
