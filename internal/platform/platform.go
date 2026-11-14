// Package platform detects the host srt runs on.
package platform

import (
	"runtime"
	"strconv"
	"strings"
)

// Info describes the host.
type Info struct {
	OS   string // darwin | linux | windows
	Arch string
}

// Detect probes the current host.
func Detect() Info {
	return Info{OS: runtime.GOOS, Arch: runtime.GOARCH}
}

// VersionLess compares dotted numeric versions like 2.1.311 or 22.12; a
// missing or non-numeric part counts as 0.
func VersionLess(a, b string) bool {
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
	return false
}
