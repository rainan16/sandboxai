//go:build darwin || linux

package platform

import (
	"os"
	"testing"
)

func TestIsForeground(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if isForeground(int(f.Fd())) {
		t.Error("isForeground(/dev/null) = true, want false (not a terminal)")
	}
}
