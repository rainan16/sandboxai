package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/rainan16/sandboxai/internal/policy"
)

func TestMultiFlag(t *testing.T) {
	var m multi
	for _, v := range []string{"a, b", "", "c,,"} {
		if err := m.Set(v); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(m, multi{"a", "b", "c"}) {
		t.Fatalf("multi = %v", m)
	}
}

func TestAbsPath(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip(err)
	}
	if got := absPath("~/x"); got != filepath.Join(home, "x") {
		t.Errorf("absPath(~/x) = %q", got)
	}
	if got := absPath("~"); got != home {
		t.Errorf("absPath(~) = %q", got)
	}
	if got := absPath("rel"); !filepath.IsAbs(got) {
		t.Errorf("absPath(rel) = %q, not absolute", got)
	}
}

// Bad input never reaches a backend: run exits non-zero instead of running unsandboxed.
func TestRunFailsClosed(t *testing.T) {
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devnull.Close()
	old := os.Stderr
	os.Stderr = devnull
	defer func() { os.Stderr = old }()

	for name, args := range map[string][]string{
		"bad flag":        {"--nope"},
		"unknown secret":  {"--dry-run", "--secret", "nope", "--", "true"},
		"secret env":      {"--dry-run", "--env", "GITHUB_TOKEN", "--", "true"},
		"write disk":      {"--dry-run", "--allow-write", "/", "--", "true"},
		"read home":       {"--dry-run", "--allow-read", "~", "--", "true"},
		"broad host":      {"--dry-run", "--allow-net", "*.com", "--", "true"},
		"broad host flag": {"--dry-run", "--allow-net", "*", "--", "true"},
	} {
		if code := cmdRun(args); code == 0 {
			t.Errorf("%s: exit code 0, want non-zero", name)
		}
	}

	// Started from the home directory, the workdir would be all of home.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(home)
	if code := cmdRun([]string{"--dry-run", "--", "true"}); code == 0 {
		t.Error("workdir = home: exit code 0, want non-zero")
	}
}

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
	if cmdAllow([]string{"local-ports"}) != 0 || !load().AllowLocalPorts {
		t.Error("allow local-ports not saved")
	}
	if cmdAllow([]string{"rm", "local-ports"}) != 0 || load().AllowLocalPorts {
		t.Error("allow rm local-ports not saved")
	}
	if cmdStrict([]string{"maybe"}) == 0 {
		t.Error("strict maybe: exit code 0")
	}
}
