package backend

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestAppArmorPolicy(t *testing.T) {
	pol := appArmorPolicy("/usr/bin/bwrap", `/opt/zoë/n "x"/apply-seccomp`)
	for _, want := range []string{
		"abi <abi/4.0>,",
		"include <tunables/global>",
		`profile sandboxai-bwrap "/usr/bin/bwrap" flags=(attach_disconnected,mediate_deleted) {`,
		"  allow px /** -> sandboxai-bwrap-child,",
		// Non-ASCII stays as is; only " and \ (and globs) are escaped.
		`profile sandboxai-srt-seccomp "/opt/zoë/n \"x\"/apply-seccomp" flags=(attach_disconnected,mediate_deleted) {`,
		"  allow px /** -> sandboxai-srt-command,",
	} {
		if !strings.Contains(pol, want) {
			t.Errorf("policy lacks %q:\n%s", want, pol)
		}
	}
	if strings.Contains(pol, "unconfined") {
		t.Errorf("an unconfined profile hands its rights to whatever it starts:\n%s", pol)
	}
	// Whatever bwrap or the helper starts gets neither capabilities nor user
	// namespaces: otherwise any program could run them around the restriction
	// (the helper with SRT_ALLOW_NESTED_USERNS=1 lifts its own userns block).
	for _, name := range []string{"sandboxai-bwrap-child", "sandboxai-srt-command"} {
		i := strings.Index(pol, "profile "+name+" ")
		if i < 0 {
			t.Fatalf("no profile %s:\n%s", name, pol)
		}
		body := pol[i : i+strings.Index(pol[i:], "}\n")]
		if strings.Contains(body, "allow capability") || strings.Contains(body, "userns") ||
			!strings.Contains(body, "audit deny capability,") || !strings.Contains(body, "allow pix /**,") {
			t.Errorf("%s not confined:\n%s", name, body)
		}
	}
	// Glob characters are globs even in quotes: escaped too.
	if got := aaQuote(`/a\b/{x}*[1]?^`); got != `"/a\\b/\{x\}\*\[1\]\?\^"` {
		t.Errorf("aaQuote = %s", got)
	}
}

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
	// Resolved through the symlinked package dir: AppArmor attaches by real path.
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

// Under Ubuntu's restriction the narrow profile comes first; elsewhere the
// kernel settings are the fix.
func TestNamespaceFix(t *testing.T) {
	msg := namespaceFix("bwrap failed", true)
	prof, sysctl := strings.Index(msg, "--apparmor-install"), strings.Index(msg, "apparmor_restrict_unprivileged_userns=0")
	if prof < 0 || sysctl < 0 || prof > sysctl {
		t.Errorf("restricted: want profile before sysctl: %s", msg)
	}
	if !strings.Contains(msg, "max_user_namespaces") {
		t.Errorf("restricted: kernel hint missing: %s", msg)
	}
	if !strings.Contains(msg, "--apparmor-install | sudo sh") {
		t.Errorf("restricted: install command missing: %s", msg)
	}
	msg = namespaceFix("bwrap failed", false)
	if strings.Contains(msg, "apparmor") || !strings.Contains(msg, "max_user_namespaces") {
		t.Errorf("not restricted: %s", msg)
	}
}

// The script copies the helper to the root-owned path the policy names and
// installs the policy through a root-only temp file (no fixed /tmp name).
func TestInstallScript(t *testing.T) {
	sc := installScript("/home/u/it's/apply-seccomp", "abc123", appArmorPolicy("/usr/bin/bwrap", RootHelper))
	for _, want := range []string{
		"set -eu",
		"d=$(mktemp -d)",
		`cp '/home/u/it'\''s/apply-seccomp' "$d/apply-seccomp"`,
		// Hash checked on root's own copy, before it gets the profile.
		`echo "abc123  $d/apply-seccomp" | sha256sum -c --quiet -`,
		`install -D -o root -g root -m 755 "$d/apply-seccomp" '` + RootHelper + "'",
		"<<'SANDBOXAI_POLICY'",
		`profile sandboxai-srt-seccomp "` + RootHelper + `"`,
		`install -o root -g root -m 644 "$d/policy" /etc/apparmor.d/sandboxai`,
		"apparmor_parser -r /etc/apparmor.d/sandboxai",
	} {
		if !strings.Contains(sc, want) {
			t.Errorf("script lacks %q:\n%s", want, sc)
		}
	}
	if strings.Index(sc, "sha256sum") > strings.Index(sc, "install -D") {
		t.Errorf("helper installed before its hash is checked:\n%s", sc)
	}
	if strings.Contains(sc, "/tmp/") {
		t.Errorf("script uses a fixed /tmp path:\n%s", sc)
	}
}

// A path a user can write is no anchor for a profile.
func TestRootOwned(t *testing.T) {
	if err := rootOwned("/"); err != nil && os.Getuid() == 0 {
		t.Errorf("/: %v", err)
	}
	f := filepath.Join(t.TempDir(), "apply-seccomp")
	if err := os.WriteFile(f, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if os.Getuid() != 0 && rootOwned(f) == nil {
		t.Errorf("%s (owned by uid %d) counted as root-owned", f, os.Getuid())
	}
}

func TestOtherBwrapProfiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("sandboxai", `profile sandboxai-bwrap "/usr/bin/bwrap" {}`)
	write("firefox", `profile firefox /usr/lib/firefox/firefox {}`)
	if got := otherBwrapProfiles(dir, "/usr/bin/bwrap"); len(got) != 0 {
		t.Errorf("own policy or unrelated profile counted: %v", got)
	}
	write("bwrap-userns-restrict", `profile bwrap /usr/bin/bwrap flags=(unconfined) {}`)
	if got := otherBwrapProfiles(dir, "/usr/bin/bwrap"); len(got) != 1 || filepath.Base(got[0]) != "bwrap-userns-restrict" {
		t.Errorf("other bwrap profile not found: %v", got)
	}
}

// The pinned hashes belong to the installed srt, when it is the pinned
// release (skipped elsewhere): a stale hash after an srt bump fails here.
func TestSeccompHelperSHA256(t *testing.T) {
	out, err := exec.Command("npm", "root", "-g").Output()
	if err != nil {
		t.Skip("npm not found")
	}
	pkg := filepath.Join(strings.TrimSpace(string(out)), filepath.FromSlash(srtPackage))
	for arch, want := range SeccompHelperSHA256 {
		path, err := findSeccompHelper(arch, pkg)
		if err != nil {
			t.Skipf("srt %s not installed: %v", SrtVersion, err)
		}
		if got, err := fileSHA256(path); err != nil || got != want {
			t.Errorf("%s: sha256 %s, pinned %s", path, got, want)
		}
	}
}
