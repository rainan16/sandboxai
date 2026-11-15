package backend

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFindSeccompHelper(t *testing.T) {
	real := t.TempDir()
	pkg := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, pkg); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(real, "vendor", "seccomp", "x64", "apply-seccomp")
	if err := os.MkdirAll(filepath.Dir(helper), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(helper, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	writeVersion := func(v string) {
		if err := os.WriteFile(filepath.Join(real, "package.json"), []byte(`{"name":"x","version":"`+v+`"}`), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Another srt release: its helper may not fit the pinned srt.
	writeVersion("0.0.1")
	if _, err := findSeccompHelper("amd64", pkg); err == nil {
		t.Error("helper from another srt release accepted")
	}
	writeVersion(SrtVersion)
	want, _ := filepath.EvalSymlinks(helper)
	if got, err := findSeccompHelper("amd64", pkg); err != nil || got != want {
		t.Errorf("amd64: %q, %v, want %q", got, err, want)
	}
	if _, err := findSeccompHelper("arm64", pkg); err == nil {
		t.Error("arm64: found a helper that is not there")
	}
	if _, err := findSeccompHelper("riscv64", pkg); err == nil {
		t.Error("riscv64: no helper exists for it")
	}
}

// Under Ubuntu's restriction: srt's documented fix, permanent, with its cost
// and a link to srt; Ubuntu's bwrap profile disabled with it or after it,
// never alone (bwrap needs it while the restriction is on); elsewhere the
// kernel settings are the fix. The command is one backticked line (CI runs it).
func TestNamespaceFix(t *testing.T) {
	cmd := func(msg string) string {
		i := strings.Index(msg, "Run: `")
		if i < 0 {
			return ""
		}
		rest := msg[i+len("Run: `"):]
		return rest[:strings.Index(rest, "`")]
	}
	msg := namespaceFix("bwrap failed", true, false)
	for _, want := range []string{SrtUbuntuDoc, "Machine-wide", "max_user_namespaces"} {
		if !strings.Contains(msg, want) {
			t.Errorf("restricted: lacks %q: %s", want, msg)
		}
	}
	if cmd(msg) != userNSSysctl {
		t.Errorf("restricted: command %q", cmd(msg))
	}
	if c := cmd(namespaceFix("x", true, true)); c != userNSSysctl+" && "+bwrapProfileOff {
		t.Errorf("restricted + profile: command %q", c)
	}
	if c := cmd(namespaceFix("x", false, true)); c != bwrapProfileOff {
		t.Errorf("profile only: command %q", c)
	}
	msg = namespaceFix("bwrap failed", false, false)
	if strings.Contains(msg, "apparmor") || cmd(msg) != "" || !strings.Contains(msg, "max_user_namespaces") {
		t.Errorf("not restricted: %s", msg)
	}
}
