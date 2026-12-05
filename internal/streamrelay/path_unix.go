//go:build !windows

package streamrelay

import "syscall"

// MaxSocketPath is the longest path a Unix socket may have, leaving room
// for the terminating NUL, as Rex counts it.
const MaxSocketPath = len(syscall.RawSockaddrUnix{}.Path) - 1
