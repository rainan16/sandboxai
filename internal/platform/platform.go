// Package platform detects the host srt runs on.
package platform

import (
	"os"
	"runtime"
	"strconv"
	"strings"
)

// Info describes the host.
type Info struct {
	OS   string // darwin | linux | windows
	Arch string
	// WSL is the WSL version on a Linux host: 0 (not WSL), 1 or 2.
	WSL int
	// WinDrives: on WSL2, where the Windows drives are mounted (/mnt/c, or
	// /c with wsl.conf `[automount] root=/`).
	WinDrives []string
}

// Detect probes the current host.
func Detect() Info {
	i := Info{OS: runtime.GOOS, Arch: runtime.GOARCH}
	if i.OS == "linux" {
		b, _ := os.ReadFile("/proc/sys/kernel/osrelease")
		i.WSL = WSLVersion(string(b))
		if i.WSL == 0 && wslMarkers() {
			i.WSL = 2 // custom WSL2 kernel without "microsoft" in its name
		}
		if i.WSL == 2 {
			m, _ := os.ReadFile("/proc/self/mounts")
			i.WinDrives = WinDrives(string(m))
		}
	}
	return i
}

// wslMarkers: signs of WSL that do not depend on the kernel name. A custom
// WSL2 kernel can drop "microsoft" from its release; treating it as plain
// Linux would leave the Windows drives readable. WSL1 is told apart by its
// release first (WSLVersion), so here they mean WSL2.
func wslMarkers() bool {
	for _, p := range []string{"/proc/sys/fs/binfmt_misc/WSLInterop", "/run/WSL"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return os.Getenv("WSL_DISTRO_NAME") != ""
}

// WSLVersion reads the kernel release. WSL1 reports the Windows build and
// nothing else, "4.4.0-19041-Microsoft"; every other release that names
// Microsoft is a WSL2 kernel ("5.15.167.4-microsoft-standard-WSL2", or a
// custom one such as "6.6.36-microsoft-custom"). 0 means not WSL.
func WSLVersion(osrelease string) int {
	r := strings.TrimSpace(osrelease)
	switch {
	case strings.HasSuffix(r, "-Microsoft"):
		return 1
	case strings.Contains(strings.ToLower(r), "microsoft"):
		return 2
	default:
		return 0
	}
}

// WinDrives returns the mount points of Windows drives in a /proc/mounts
// listing: drvfs, which WSL2 serves over 9p ("C:\ /mnt/c 9p
// rw,...,aname=drvfs;path=C:\;...") or virtiofs (source "drvfsC").
func WinDrives(mounts string) []string {
	var out []string
	for _, line := range strings.Split(mounts, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		src, dir, fstype, opts := f[0], unescapeMount(f[1]), f[2], f[3]
		if fstype == "drvfs" || fstype == "9p" && strings.Contains(opts, "aname=drvfs") ||
			fstype == "virtiofs" && strings.HasPrefix(strings.ToLower(src), "drvfs") {
			out = append(out, dir)
		}
	}
	return out
}

// unescapeMount decodes the octal escapes /proc/mounts uses for spaces,
// tabs, newlines and backslashes in paths (\040).
func unescapeMount(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// VersionLess compares dotted numeric versions like 2.1.311 or 22.12; a
// missing or non-numeric part counts as 0.
func VersionLess(a, b string) bool {
	// A pre-release (2.3.0-alpha.1) comes before its release (2.3.0).
	a, preA, _ := strings.Cut(a, "-")
	b, preB, _ := strings.Cut(b, "-")
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < max(len(pa), len(pb)); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x < y
		}
	}
	return preA != "" && (preB == "" || preLess(preA, preB))
}

// preLess orders pre-release tags by dot-separated parts: numbers
// numerically (alpha.9 < alpha.10), words as text, numbers before words.
func preLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < min(len(pa), len(pb)); i++ {
		x, errX := strconv.Atoi(pa[i])
		y, errY := strconv.Atoi(pb[i])
		switch {
		case errX == nil && errY == nil && x != y:
			return x < y
		case errX == nil && errY != nil:
			return true
		case errX != nil && errY == nil:
			return false
		case errX != nil && pa[i] != pb[i]:
			return pa[i] < pb[i]
		}
	}
	return len(pa) < len(pb)
}
