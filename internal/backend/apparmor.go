package backend

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/rainan16/sandboxai/internal/platform"
)

// Ubuntu 24.04+ restricts unprivileged user namespaces with AppArmor: a new
// one gets no capabilities. srt needs them twice: bubblewrap builds the
// sandbox in one, and srt's seccomp helper (apply-seccomp) makes a nested
// one for its own PID and mount namespaces. Turning the restriction off
// (sysctl) opens it for every program. sandboxai's AppArmor policy grants it
// to these two binaries only, and confines what they start, so neither is a
// way around it for other programs (gap P9, srt README).

// appArmorRestricts reports whether the Ubuntu restriction is on.
func appArmorRestricts() bool {
	b, err := os.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

const srtPackage = "@anthropic-ai/sandbox-runtime"

// RootHelper is the root-owned copy of srt's helper that the AppArmor policy
// names. A profile attaches by path, so a path the user can write would let
// any program of that user take the helper's place (nvm, user npm prefix).
// Versioned: after an srt upgrade it is missing until the policy is
// installed again.
const RootHelper = "/usr/local/libexec/sandboxai/srt-" + SrtVersion + "/apply-seccomp"

// appArmorFile is where the install script puts the policy.
const appArmorFile = "/etc/apparmor.d/sandboxai"

// seccompHelper is the apply-seccomp binary srt runs, looked up once per
// process and pinned in srt's settings: the root-owned copy when installed,
// else the one in srt's package. Required on Linux: without it srt runs with
// no Unix-socket filter and only logs that (ADR 0004: fail closed).
var seccompHelper = sync.OnceValues(func() (string, error) {
	if rootOwned(RootHelper) == nil {
		return RootHelper, nil
	}
	return packageHelper()
})

// packageHelper is apply-seccomp in srt's npm package for this CPU.
var packageHelper = sync.OnceValues(func() (string, error) {
	// npm links bin -> <package>/dist/cli.js. A wrapper script instead of a
	// link (pnpm, volta, asdf) leads nowhere: then ask npm for its global root.
	if bin, err := exec.LookPath("srt"); err == nil {
		if cli, err := filepath.EvalSymlinks(bin); err == nil {
			if path, err := findSeccompHelper(runtime.GOARCH, filepath.Dir(filepath.Dir(cli))); err == nil {
				return path, nil
			}
		}
	}
	out, err := exec.Command("npm", "root", "-g").Output()
	if err != nil {
		return "", errors.New("srt's seccomp helper not found: srt on PATH is not a link into its npm package (pnpm, volta, asdf?) and npm is not available to find its global root")
	}
	return findSeccompHelper(runtime.GOARCH, filepath.Join(strings.TrimSpace(string(out)), filepath.FromSlash(srtPackage)))
})

// findSeccompHelper returns vendor/seccomp/<arch>/apply-seccomp in srt's
// package dir, with symlinks resolved. The package must be the pinned srt
// release: a helper from another install may not fit the srt that runs it.
func findSeccompHelper(arch, pkg string) (string, error) {
	dirs := map[string]string{"amd64": "x64", "arm64": "arm64"}
	if dirs[arch] == "" {
		return "", fmt.Errorf("srt has no seccomp helper for %s", arch)
	}
	var meta struct{ Version string }
	if b, err := os.ReadFile(filepath.Join(pkg, "package.json")); err != nil || json.Unmarshal(b, &meta) != nil {
		return "", fmt.Errorf("srt's package not found at %s", pkg)
	} else if meta.Version != SrtVersion {
		return "", fmt.Errorf("srt at %s is %s, need %s", pkg, meta.Version, SrtVersion)
	}
	path, err := filepath.EvalSymlinks(filepath.Join(pkg, "vendor", "seccomp", dirs[arch], "apply-seccomp"))
	if err != nil {
		return "", fmt.Errorf("srt's seccomp helper not found in %s", pkg)
	}
	return path, nil
}

// rootOwned: path and every folder above it belong to root and only root
// can write them, so no user program can replace the file.
func rootOwned(path string) error {
	for p := path; ; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		uid, ok := fileOwner(fi)
		if !ok || uid != 0 || fi.Mode().Perm()&0o022 != 0 || fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is not owned and only writable by root", p)
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}

// otherBwrapProfiles lists files in dir (/etc/apparmor.d) other than ours
// that name bwrap: a second profile for the same binary makes the
// attachment ambiguous, and the other one may win.
func otherBwrapProfiles(dir, bwrap string) []string {
	entries, _ := os.ReadDir(dir)
	var out []string
	for _, e := range entries {
		if !e.Type().IsRegular() || e.Name() == filepath.Base(appArmorFile) {
			continue
		}
		if b, err := os.ReadFile(filepath.Join(dir, e.Name())); err == nil && strings.Contains(string(b), bwrap) {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

// AppArmorInstall returns a shell script, run as root, that copies srt's
// helper to RootHelper and loads sandboxai's AppArmor policy. It refuses
// what the policy cannot make safe: a bwrap a user could replace, or another
// profile for bwrap.
func AppArmorInstall(p platform.Info) (string, error) {
	if p.OS != "linux" {
		return "", errors.New("AppArmor is for Linux only")
	}
	bwrap, err := exec.LookPath("bwrap")
	if err == nil {
		bwrap, err = filepath.EvalSymlinks(bwrap)
	}
	if err != nil {
		return "", errors.New("bubblewrap not found (apt install bubblewrap)")
	}
	if err := rootOwned(bwrap); err != nil {
		return "", fmt.Errorf("bubblewrap must be a root-owned system install for the AppArmor policy: %w", err)
	}
	if other := otherBwrapProfiles(filepath.Dir(appArmorFile), bwrap); len(other) > 0 {
		return "", fmt.Errorf("another AppArmor profile already names %s (%s); two profiles for one binary make it unclear which applies", bwrap, strings.Join(other, ", "))
	}
	src, err := packageHelper()
	if err != nil {
		return "", err
	}
	sum := SeccompHelperSHA256[p.Arch]
	if got, err := fileSHA256(src); err != nil || got != sum {
		return "", fmt.Errorf("%s is not srt %s's seccomp helper (sha256 %s, want %s): reinstall srt (npm i -g %s@%s)", src, SrtVersion, got, sum, srtPackage, SrtVersion)
	}
	return installScript(src, sum, appArmorPolicy(bwrap, RootHelper)), nil
}

func fileSHA256(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

// installScript: copy the helper into a root-only temp dir and check its
// hash there (the source may sit in a user-writable npm folder and change
// after sandboxai checked it), then install it, write the policy and load
// it. set -e: a failed step leaves the old policy in place.
func installScript(src, sum, policy string) string {
	return `#!/bin/sh
# sandboxai: AppArmor policy for srt under Ubuntu's user namespace
# restriction. Review, then run as root:
#   sandboxai doctor --apparmor-install | sudo sh
set -eu
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
cp ` + shQuote(src) + ` "$d/apply-seccomp"
echo "` + sum + `  $d/apply-seccomp" | sha256sum -c --quiet -
install -D -o root -g root -m 755 "$d/apply-seccomp" ` + shQuote(RootHelper) + `
cat > "$d/policy" <<'SANDBOXAI_POLICY'
` + policy + `SANDBOXAI_POLICY
install -o root -g root -m 644 "$d/policy" ` + appArmorFile + `
apparmor_parser -r ` + appArmorFile + `
echo "sandboxai: AppArmor policy loaded (` + appArmorFile + `)"
`
}

// shQuote quotes for sh: single quotes, with ' as '\”.
func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// appArmorPolicy: four profiles, after Ubuntu's own bwrap-userns-restrict.
// The two binaries may create user namespaces and use capabilities in them;
// whatever they start may do neither, so running them is no way around the
// restriction for other programs.
//   - sandboxai-bwrap: bubblewrap builds the sandbox; what it starts runs
//     under sandboxai-bwrap-child.
//   - sandboxai-bwrap-child: pix: a program with its own profile (the
//     helper) switches to it, everything else stays here. srt has bwrap
//     start a shell, which starts the helper.
//   - sandboxai-srt-seccomp: the helper makes its nested PID and mount
//     namespaces; what it starts runs under sandboxai-srt-command, so
//     SRT_ALLOW_NESTED_USERNS=1 (which lifts the helper's own userns block)
//     gives a caller nothing.
//   - sandboxai-srt-command: the sandboxed command, which srt runs without
//     capabilities anyway.
func appArmorPolicy(bwrap, helper string) string {
	const flags = " flags=(attach_disconnected,mediate_deleted) {\n"
	const rules = `  allow file rwlkm /{**,},
  allow network,
  allow unix,
  allow ptrace,
  allow signal,
  allow mqueue,
  allow io_uring,
  allow mount,
  allow umount,
  allow pivot_root,
  allow dbus,
`
	privileged := func(name, path, child string) string {
		return "profile " + name + " " + aaQuote(path) + flags +
			"  allow capability,\n  allow userns,\n" + rules +
			"  allow px /** -> " + child + ",\n}\n"
	}
	confined := func(name string) string {
		return "profile " + name + flags + rules + "  allow pix /**,\n  audit deny capability,\n}\n"
	}
	return `# sandboxai: user namespaces for bubblewrap and srt's seccomp helper under
# Ubuntu's AppArmor restriction. What they start gets no capabilities and no
# user namespaces. Made by ` + "`sandboxai doctor --apparmor-install`" + `; install
# again after upgrading srt.
abi <abi/4.0>,
include <tunables/global>

` + privileged("sandboxai-bwrap", bwrap, "sandboxai-bwrap-child") + "\n" +
		confined("sandboxai-bwrap-child") + "\n" +
		privileged("sandboxai-srt-seccomp", helper, "sandboxai-srt-command") + "\n" +
		confined("sandboxai-srt-command")
}

// aaQuote quotes a path for AppArmor. Glob characters are globs even in
// quotes, so they are escaped too; Go's %q would turn non-ASCII into \u
// escapes AppArmor cannot read.
func aaQuote(path string) string {
	var b strings.Builder
	for _, r := range path {
		if strings.ContainsRune(`\"*?[]{}^`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return `"` + b.String() + `"`
}

// kernelHint: settings that turn user namespaces off on any kernel.
const kernelHint = "check kernel.unprivileged_userns_clone and user.max_user_namespaces"

// namespaceFix adds the fix to a failed namespace probe: under Ubuntu's
// restriction sandboxai's policy first and the machine-wide sysctl second,
// then the kernel settings, which can fail it as well; elsewhere only those.
func namespaceFix(problem string, restricted bool) string {
	if restricted {
		return problem + ". AppArmor restricts unprivileged user namespaces, which srt needs. " +
			"Fix for bubblewrap and srt only: sandboxai doctor --apparmor-install | sudo sh (run it without `| sudo sh` to review; again after upgrading srt). " +
			"Or turn the restriction off for every program: sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0. " +
			"If it still fails, " + kernelHint
	}
	return problem + " (" + kernelHint + ")"
}
