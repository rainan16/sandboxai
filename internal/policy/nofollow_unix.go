//go:build !windows

package policy

import "syscall"

// oNoFollow makes open fail on a link at the last path element.
const oNoFollow = syscall.O_NOFOLLOW
