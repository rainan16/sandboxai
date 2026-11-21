package platform

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
)

// Warn prints a warning: the first line after "sandboxai: warning:", the
// rest indented below it, yellow on a terminal (see Yellow).
func Warn(w io.Writer, lines ...string) {
	text := "sandboxai: warning: " + strings.Join(lines, "\n  ")
	if f, ok := w.(*os.File); ok {
		text = Yellow(f, text)
	}
	fmt.Fprintln(w, text)
}

// Yellow returns s in bold bright yellow on a terminal (see paint).
func Yellow(f *os.File, s string) string { return paint(f, "1;93", s) }

// Red returns s in bold bright red on a terminal (see paint).
func Red(f *os.File, s string) string { return paint(f, "1;91", s) }

// paint wraps s in the SGR code when f is a terminal and NO_COLOR is unset,
// so logs and pipes stay plain. Not on Windows, where older consoles print
// the escape codes.
func paint(f *os.File, code, s string) string {
	if os.Getenv("NO_COLOR") != "" || runtime.GOOS == "windows" {
		return s
	}
	if fi, err := f.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}
