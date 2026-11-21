package platform

import (
	"errors"
	"os/exec"
	"runtime"
)

// HostGit returns the host's git binary. On macOS, /usr/bin/git is a stub
// that opens the developer tools install dialog when they are missing; it
// counts as no git, so a run (or each proxied git request) never pops it up.
func HostGit() (string, error) {
	git, err := exec.LookPath("git")
	if err != nil {
		return "", errors.New("git is not installed on the host")
	}
	if runtime.GOOS == "darwin" && git == "/usr/bin/git" && exec.Command("xcode-select", "-p").Run() != nil {
		return "", errors.New("git is not installed on the host (the macOS developer tools are missing: xcode-select --install)")
	}
	return git, nil
}
