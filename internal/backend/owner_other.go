//go:build !linux

package backend

// fileOwner: leftovers (F57) are Linux only; elsewhere the owner is unknown.
func fileOwner(string) (int, bool) { return 0, false }
