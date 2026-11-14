package policy

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestValidateDomain(t *testing.T) {
	for _, d := range []string{"gitlab.com", "*.gitlab.com", "gitlab.mycorp.example"} {
		if err := ValidateDomain(d); err != nil {
			t.Errorf("%s: %v", d, err)
		}
	}
	for _, d := range []string{"*gitlab.*", "gitlab.*", "*.com", "*", "com", "https://gitlab.com", "gitlab.com/x", "gitlab.com:443", "a..com"} {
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
	for _, p := range []string{"/", "//", home, home + "/", home + "/src/..", filepath.Dir(home), "rel/dir", "~/src"} {
		if ValidatePath(p) == nil {
			t.Errorf("%s: accepted, want error", p)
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
