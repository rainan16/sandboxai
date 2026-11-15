package backend

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// Ubuntu 24.04+ restricts unprivileged user namespaces with AppArmor: a new
// one gets no capabilities. srt needs them twice: bubblewrap builds the
// sandbox in one, and srt's seccomp helper (apply-seccomp) makes a nested
// one for its own PID and mount namespaces. No AppArmor profile can grant
// the helper that: bubblewrap sets no_new_privs before it starts anything,
// and AppArmor then allows no switch to a wider profile (gap P9, ADR 0015).
// The fix is srt's own: turn the restriction off.

// appArmorRestricts reports whether the Ubuntu restriction is on.
func appArmorRestricts() bool {
	b, err := os.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

const srtPackage = "@anthropic-ai/sandbox-runtime"

// seccompHelper is apply-seccomp in srt's npm package for this CPU, looked
// up once per process and pinned in srt's settings. Required on Linux:
// without it srt runs with no Unix-socket filter and only logs that
// (ADR 0004: fail closed).
var seccompHelper = sync.OnceValues(func() (string, error) {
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

// SrtUbuntuDoc is srt's own note on Ubuntu's restriction and its fix.
const SrtUbuntuDoc = "https://github.com/anthropics/sandbox-runtime#platform-specific-dependencies"

// userNSSysctl turns Ubuntu's restriction off for good. 99-: after the
// distribution's own files, which turn it on.
const userNSSysctl = "echo kernel.apparmor_restrict_unprivileged_userns=0 | sudo tee /etc/sysctl.d/99-srt-userns.conf && sudo sysctl --system"

// kernelHint: settings that turn user namespaces off on any kernel.
const kernelHint = "check kernel.unprivileged_userns_clone and user.max_user_namespaces"

// namespaceFix adds the fix to a failed namespace probe: under Ubuntu's
// restriction srt's documented sysctl, with its cost, then the kernel
// settings, which can fail it as well; elsewhere only those.
func namespaceFix(problem string, restricted bool) string {
	if restricted {
		return problem + ". Ubuntu's AppArmor restricts unprivileged user namespaces, which srt needs (not a sandboxai setting; srt's documented fix: " + SrtUbuntuDoc + "). " +
			"Fix (machine-wide: every program may create user namespaces again, as on Debian or Fedora): " + userNSSysctl + ". " +
			"If it still fails, " + kernelHint
	}
	return problem + " (" + kernelHint + ")"
}
