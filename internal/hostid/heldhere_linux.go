package hostid

import (
	"bytes"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// lockHeldHere reports whether a process on this machine holds the lock at
// path, as Rex decides it on Linux: this kernel lists every lock its
// processes hold in /proc/locks, by device and inode, even on NFS, where
// a lock held on another machine is not listed. A list that cannot be
// read names no lock.
func lockHeldHere(path, _ string) bool {
	var st unix.Stat_t
	if unix.Stat(path, &st) != nil {
		return false
	}
	locks, err := os.ReadFile("/proc/locks")
	if err != nil {
		return false
	}
	file := []byte(fmt.Sprintf("%02x:%02x:%d", unix.Major(st.Dev), unix.Minor(st.Dev), st.Ino))
	for _, line := range bytes.Split(locks, []byte("\n")) {
		for _, field := range bytes.Fields(line) {
			if bytes.Equal(field, file) {
				return true
			}
		}
	}
	return false
}
