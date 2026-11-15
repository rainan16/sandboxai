//go:build !darwin && !linux && !windows

package platform

// InForeground is false on hosts sandboxai does not support: SIGINT then
// stops a run like SIGTERM.
func InForeground() bool { return false }
