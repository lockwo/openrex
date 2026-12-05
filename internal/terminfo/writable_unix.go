//go:build !windows

package terminfo

import "syscall"

// writable reports whether this account may write path.
func writable(path string) bool { return syscall.Access(path, 2) == nil }
