package policy

import "os"

// oNoFollow: none on Windows; gitExclude's checks after opening still apply.
const oNoFollow = 0

// linkCount: not checked on Windows (the F55 files are Linux only).
func linkCount(os.FileInfo) uint64 { return 1 }
