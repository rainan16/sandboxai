package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestValidateDomain(t *testing.T) {
	for _, d := range []string{"gitlab.com", "*.gitlab.com", "gitlab.mycorp.example", "gitlab.com:443", "*.gitlab.com:8443", "git.corp.example:65535"} {
		if err := ValidateDomain(d); err != nil {
			t.Errorf("%s: %v", d, err)
		}
	}
	for _, d := range []string{"*gitlab.*", "gitlab.*", "*.com", "*", "com", "https://gitlab.com", "gitlab.com/x", "a..com",
		"gitlab.com:", "gitlab.com:0", "gitlab.com:65536", "gitlab.com:08", "gitlab.com:+1", "gitlab.com:x", "a:b.com:443", "[::1]:443", ":443", "*:22"} {
		if ValidateDomain(d) == nil {
			t.Errorf("%s: accepted, want error", d)
		}
	}
}

func TestValidatePath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, p := range []string{"/data", home + "/src", "/Users/Shared/x"} {
		if err := ValidatePath(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	// Wildcards: srt would expand them (home + "/*" is all of home, G26).
	for _, p := range []string{"/", "//", home, home + "/", home + "/src/..", filepath.Dir(home), "rel/dir", "~/src",
		home + "/*", home + "/**", home + "*", "/*", "/*/**", home + "/s?c", home + "/[a-z]*", home + "/x]"} {
		if ValidatePath(p) == nil {
			t.Errorf("%s: accepted, want error", p)
		}
	}
}

// A symlink to ~, to a parent of ~ or to / is as broad as its target (G25);
// a link to a folder below ~ is fine.
func TestValidatePathSymlink(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	src := filepath.Join(home, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	links := filepath.Join(t.TempDir(), "links")
	if err := os.Mkdir(links, 0o755); err != nil {
		t.Fatal(err)
	}
	link := func(name, target string) string {
		p := filepath.Join(links, name)
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, p := range []string{link("home", home), link("parent", base), link("root", "/")} {
		if err := (Policy{Workdir: p}).Validate(); err == nil {
			t.Errorf("workdir %s accepted", p)
		}
		if ValidatePath(p) == nil {
			t.Errorf("grant %s accepted", p)
		}
	}
	// HOME itself given through a link: the resolved home counts too.
	t.Setenv("HOME", link("homelink", home))
	if ValidatePath(home) == nil {
		t.Errorf("%s (HOME's target) accepted", home)
	}
	for _, p := range []string{link("src", src), filepath.Join(links, "missing")} {
		if err := ValidatePath(p); err != nil {
			t.Errorf("%s refused: %v", p, err)
		}
	}
}

// Saved entries survive a round trip and only add to the policy.
func TestConfigRoundTripAndApply(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "config.json")
	c, err := LoadConfig(path)
	if err != nil || c.Len() != 0 {
		t.Fatalf("missing file: %v, %d entries", err, c.Len())
	}
	c = Config{AllowNet: []string{"gitlab.com"}, AllowRead: []string{"/data"}, AllowWrite: []string{"/out"}, Env: []string{"FOO"}}
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	if c, err = LoadConfig(path); err != nil {
		t.Fatal(err)
	}
	p := Default("/work")
	def := Default("/work")
	c.Apply(&p)
	if !slices.Contains(p.Network.AllowDomains, "gitlab.com") || !slices.Contains(p.ReadOnly, "/data") ||
		!slices.Contains(p.ReadWrite, "/out") || !slices.Contains(p.Env, "FOO") {
		t.Errorf("entries not applied: %+v", p)
	}
	if !slices.Equal(p.Deny, def.Deny) || !slices.Equal(p.DenyWrite, def.DenyWrite) {
		t.Error("config changed the deny lists")
	}
}

func TestValidateEnv(t *testing.T) {
	for _, e := range []string{"FOO", "GOFLAGS", "NODE_OPTIONS", "TOKENIZER_MODE", "KEYMAP", "XDG_SESSION_TYPE"} {
		if err := ValidateEnv(e); err != nil {
			t.Errorf("%s: %v", e, err)
		}
	}
	for _, e := range []string{"GITHUB_TOKEN", "ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY", "db_password", "NPM_CONFIG__AUTH", "GITLAB_PAT", "OPENAI_APIKEY"} {
		if ValidateEnv(e) == nil {
			t.Errorf("%s: accepted, want error", e)
		}
	}
}

// A config that a newer check rejects can still be read, so `allow rm` can fix it.
func TestReadConfigSkipsValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := (Config{Env: []string{"GITHUB_TOKEN"}}).Save(path); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Error("LoadConfig accepted a secret env entry")
	}
	if c, err := ReadConfig(path); err != nil || c.Len() != 1 {
		t.Errorf("ReadConfig: %v, %d entries", err, c.Len())
	}
}

// A rejected saved entry names the file and the `allow rm` that removes it
// (run, doctor and login stop on it).
func TestLoadConfigErrorNamesFix(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	for _, tc := range []struct {
		c    Config
		hint string
	}{
		{Config{AllowNet: []string{"*.*.example.com"}}, "allow rm net '*.*.example.com'"}, // quoted: no glob
		{Config{AllowRead: []string{"it's here"}}, `allow rm read 'it'\''s here'`},        // relative: rejected
		{Config{AllowRead: []string{"rel/path"}}, "allow rm read rel/path"},
		{Config{AllowWrite: []string{"/"}}, "allow rm write /"},
		{Config{AllowGit: []string{"github.com/o"}}, "allow rm git github.com/o"},
		{Config{Env: []string{"GITHUB_TOKEN"}}, "allow rm env GITHUB_TOKEN"},
	} {
		if err := tc.c.Save(path); err != nil {
			t.Fatal(err)
		}
		_, err := LoadConfig(path)
		if err == nil || !strings.Contains(err.Error(), "`sandboxai "+tc.hint+"`") || !strings.Contains(err.Error(), path) {
			t.Errorf("%+v: err %v, want the path and %q", tc.c, err, tc.hint)
		}
	}
}

func TestConfigRejectsBadEntries(t *testing.T) {
	for _, c := range []Config{{AllowNet: []string{"*gitlab.*"}}, {AllowRead: []string{"rel/path"}}, {Env: []string{"GITHUB_TOKEN"}}} {
		if c.Validate() == nil {
			t.Errorf("%+v: accepted, want error", c)
		}
	}
}

// Strict mode from the config can only be turned on, never off by a policy file.
func TestConfigApplyStrict(t *testing.T) {
	p := Default("/work")
	Config{}.Apply(&p)
	if p.Strict || p.AllowWebSearch {
		t.Error("strict on by default")
	}
	Config{Strict: true, AllowWebSearch: true}.Apply(&p)
	if !p.Strict || !p.AllowWebSearch {
		t.Error("strict not applied")
	}
	p.Strict = true
	Config{}.Apply(&p)
	if !p.Strict {
		t.Error("empty config turned strict off")
	}
}

// A workdir with a wildcard names that reason, not "contains your home".
func TestValidateWorkdirWildcard(t *testing.T) {
	err := (Policy{Workdir: "/data/proj [old]"}).Validate()
	if err == nil || !strings.Contains(err.Error(), "wildcard") {
		t.Fatalf("err = %v", err)
	}
	if err := (Policy{Workdir: "/"}).Validate(); err == nil || !strings.Contains(err.Error(), "contains your home") {
		t.Fatalf("too broad: err = %v", err)
	}
}

// srt reads a portless entry as every port: it gets the web ports spelled out.
func TestSrtDomains(t *testing.T) {
	got := SrtDomains([]string{"example.com", "*.npmjs.org", "git.corp.example:8443"})
	want := []string{"example.com:443", "example.com:80", "*.npmjs.org:443", "*.npmjs.org:80", "git.corp.example:8443"}
	if !slices.Equal(got, want) {
		t.Errorf("SrtDomains = %v, want %v", got, want)
	}
	if b, _ := json.Marshal(SrtDomains(nil)); string(b) != "[]" {
		t.Errorf("empty allow list goes to srt as %s, want []", b)
	}
}
