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
func Warn(w io.Writer, lines ...string) { warn(w, Yellow, lines) }

// Alert is Warn in red: for a weakened protection the user asked for (a
// grant that opens a credential).
func Alert(w io.Writer, lines ...string) { warn(w, Red, lines) }

func warn(w io.Writer, color func(*os.File, string) string, lines []string) {
	text := "sandboxai: warning: " + strings.Join(lines, "\n  ")
	if f, ok := w.(*os.File); ok {
		text = color(f, text)
	}
	fmt.Fprintln(w, text)
}

// Yellow returns s in bold bright yellow on a terminal (see paint).
func Yellow(f *os.File, s string) string { return paint(f, "1;93", s) }

// Red returns s in bold bright red on a terminal (see paint).
func Red(f *os.File, s string) string { return paint(f, "1;91", s) }

// paint wraps s in the SGR code when Colors(f), so logs and pipes stay plain.
func paint(f *os.File, code, s string) string {
	if !Colors(f) {
		return s
	}
	return SGR(code, s)
}

// Colors reports whether output to f may be coloured: f is a terminal and
// NO_COLOR is unset. Not on Windows, where older consoles print the escape
// codes.
func Colors(f *os.File) bool {
	if os.Getenv("NO_COLOR") != "" || runtime.GOOS == "windows" {
		return false
	}
	return IsTerminal(f)
}

// IsTerminal reports whether f is a terminal.
func IsTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// SGR wraps s in a terminal colour code; callers check Colors first.
func SGR(code, s string) string { return "\033[" + code + "m" + s + "\033[0m" }
