package backend

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/rainan16/sandboxai/internal/policy"
)

func TestSrtSettings(t *testing.T) {
	pol := policy.Default("/work")
	pol.ReadWrite = []string{"/extra"}
	pol.Network.AllowDomains = []string{"example.com"}
	if err := pol.AddRoute("anthropic"); err != nil {
		t.Fatal(err)
	}
	const proxyURL = "http://sandboxai:tok@127.0.0.1:1234"
	set := (srt{}).settings(&Session{Policy: pol, ProxyURL: proxyURL}, "", "/private/settings")

	if !slices.Equal(set.Filesystem.AllowWrite, []string{"/work", "/extra"}) {
		t.Fatalf("allowWrite %v", set.Filesystem.AllowWrite)
	}
	for _, d := range []string{"**/.env", "/private/settings"} {
		if !slices.Contains(set.Filesystem.DenyRead, d) || !slices.Contains(set.Filesystem.DenyWrite, d) {
			t.Fatalf("%s missing from deny lists", d)
		}
	}
	// G1: home is hidden, only granted paths are re-opened for reading.
	if !slices.Contains(set.Filesystem.DenyRead, pol.HideRead[0]) {
		t.Fatalf("home not hidden: denyRead %v", set.Filesystem.DenyRead)
	}
	if !slices.Equal(set.Filesystem.AllowRead, []string{"/work", "/extra"}) {
		t.Fatalf("allowRead %v", set.Filesystem.AllowRead)
	}
	if !slices.Equal(set.Network.AllowedDomains, []string{"example.com:443", "example.com:80", "anthropic.sandboxai.internal:80"}) {
		t.Fatalf("allowedDomains %v", set.Network.AllowedDomains)
	}
	if set.Network.ParentProxy == nil || set.Network.ParentProxy.HTTP != proxyURL || set.Network.ParentProxy.HTTPS != proxyURL {
		t.Fatalf("parentProxy %+v, want the URL with token in both", set.Network.ParentProxy)
	}

	// No network granted: no parent proxy, empty allow list (srt denies all).
	set = (srt{}).settings(&Session{Policy: policy.Default("/work")}, "")
	if set.Network.ParentProxy != nil || len(set.Network.AllowedDomains) != 0 || len(set.Network.AllowUnixSockets) != 0 {
		t.Fatalf("network not closed: %+v", set.Network)
	}

	// F17: Unix sockets only in the per-run runtime dir, which is writable.
	set = (srt{}).settings(&Session{Policy: policy.Default("/work")}, "/private/tmp/sandboxai-run-1")
	if !slices.Equal(set.Network.AllowUnixSockets, []string{"/private/tmp/sandboxai-run-1"}) ||
		!slices.Contains(set.Filesystem.AllowWrite, "/private/tmp/sandboxai-run-1") {
		t.Fatalf("runtime dir: %+v", set)
	}
	if set.Network.AllowLocalBinding {
		t.Fatal("local ports open by default")
	}

	// --allow-local-ports: dev servers may listen.
	pol = policy.Default("/work")
	pol.AllowLocalPorts = true
	if set = (srt{}).settings(&Session{Policy: pol}, ""); !set.Network.AllowLocalBinding {
		t.Fatal("allowLocalBinding not set")
	}
	// Strict mode wins over the allowance.
	pol.Strict = true
	if set = (srt{}).settings(&Session{Policy: pol}, ""); set.Network.AllowLocalBinding {
		t.Fatal("allowLocalBinding set in strict mode")
	}
}

// The exported settings are plain JSON with readable placeholders and never
// the run's real proxy token.
func TestSrtSettingsExport(t *testing.T) {
	pol := policy.Default("/work")
	js, err := (srt{}).Settings(&Session{Policy: pol, ProxyURL: "http://sandboxai:real-token@127.0.0.1:1234"})
	if err != nil {
		t.Fatal(err)
	}
	var set srtSettings
	if err := json.Unmarshal(js, &set); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, js)
	}
	out := string(js)
	if strings.Contains(out, "real-token") || !strings.Contains(out, `"http://sandboxai:<per-run token>@127.0.0.1:1234"`) || !strings.Contains(out, "<per-run runtime dir>") {
		t.Fatalf("placeholders: %s", js)
	}
}

func TestSrtSettingsLinux(t *testing.T) {
	lin := srt{linux: true}
	pol := policy.Default("/work")
	// seccomp blocks Unix sockets on Linux; srt ignores the list there.
	set := lin.settings(&Session{Policy: pol}, "/tmp/sandboxai-run-1")
	if len(set.Network.AllowUnixSockets) != 0 ||
		!slices.Contains(set.Filesystem.AllowWrite, "/tmp/sandboxai-run-1") {
		t.Fatalf("linux: %+v", set)
	}
	// Local ports cannot be enforced on Linux: refuse, never ignore.
	pol.AllowLocalPorts = true
	if _, err := lin.Plan(&Session{Policy: pol}); err == nil {
		t.Fatal("linux: local ports accepted")
	}
	pol.Strict = true // strict turns them off: nothing to refuse
	if _, err := lin.Plan(&Session{Policy: pol}); err != nil {
		t.Fatal(err)
	}
}

// The real key must never be in the env we hand to srt, even if listed in --env.
func TestSandboxEnvDropsSecrets(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-real")
	t.Setenv("UNLISTED_SECRET", "x")
	pol := policy.Default("/work")
	pol.Env = append(pol.Env, "ANTHROPIC_API_KEY")
	if err := pol.AddRoute("anthropic"); err != nil {
		t.Fatal(err)
	}
	for _, kv := range sandboxEnv(&Session{Policy: pol}) {
		if kv == "ANTHROPIC_API_KEY=sk-real" || kv == "UNLISTED_SECRET=x" {
			t.Fatalf("secret leaked: %s", kv)
		}
	}
}

// Linux: srt runs the seccomp helper sandboxai found and version-checked.
func TestSrtSettingsSeccompHelper(t *testing.T) {
	pol := policy.Default("/work")
	if set := (srt{linux: true}).settings(&Session{Policy: pol}, ""); set.Seccomp != nil {
		t.Fatalf("seccomp set without a helper: %+v", set.Seccomp)
	}
	set := (srt{linux: true, seccompHelper: "/srt/vendor/seccomp/x64/apply-seccomp"}).settings(&Session{Policy: pol}, "")
	if set.Seccomp == nil || set.Seccomp.ApplyPath != "/srt/vendor/seccomp/x64/apply-seccomp" {
		t.Fatalf("seccomp %+v", set.Seccomp)
	}
}

// The proxy URL's token is masked readably; a URL without one is kept.
func TestMaskPassword(t *testing.T) {
	for in, want := range map[string]string{
		"http://sandboxai:s3cr%2Ft@127.0.0.1:1": "http://sandboxai:<per-run token>@127.0.0.1:1",
		"http://127.0.0.1:1":                    "http://127.0.0.1:1",
	} {
		if got, err := maskPassword(in); err != nil || got != want || strings.Contains(got, "s3cr") {
			t.Errorf("maskPassword(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := maskPassword("http://[bad"); err == nil {
		t.Error("bad URL accepted")
	}
}

// srt finds its tools with `which`: without it the run would fail with
// "bubblewrap (bwrap) not installed" although it is (P10).
func TestWhichRequirement(t *testing.T) {
	if r := whichRequirement(func(string) (string, error) { return "/usr/bin/which", nil }); !r.OK || r.Have != "/usr/bin/which" {
		t.Errorf("present: %+v", r)
	}
	r := whichRequirement(func(string) (string, error) { return "", errors.New("not found") })
	if r.OK || !strings.Contains(r.Problem, "srt looks up rg, bubblewrap and socat") {
		t.Errorf("missing: %+v", r)
	}
}
