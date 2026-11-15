//go:build !unix

package backend

import "os"

// fileOwner: no uids here; nothing counts as root-owned.
func fileOwner(os.FileInfo) (uint32, bool) { return 0, false }
