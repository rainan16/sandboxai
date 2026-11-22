package main

import (
	"os"
	"runtime"
	"slices"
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
