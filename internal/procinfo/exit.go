package procinfo

import "errors"

// ErrNoProcess is WatchExit's error for a process that has already exited.
var ErrNoProcess = errors.New("no such process")

// WatchExit calls fn once, from another goroutine, when process pid exits.
// It fails with ErrNoProcess when pid has already exited, and with another
// error when the system cannot follow pid.
func WatchExit(pid int, fn func()) error {
	if pid <= 0 {
		return ErrNoProcess
	}
	return watchExit(pid, fn)
}
