//go:build darwin || freebsd

package hostid

import (
	"os"
	"path/filepath"

	"github.com/lockwo/openrex/internal/endpoint"
	"github.com/lockwo/openrex/internal/procinfo"
	"golang.org/x/sys/unix"
)

// lockHeldHere reports whether a process on this machine holds the lock at
// path, the lock of the server named id, as Rex decides it here: a lock
// on a disk of this machine is this machine's, and on a shared one it is
// when the server's runtime record names a process that still runs here.
func lockHeldHere(path, id string) bool {
	return onLocalFilesystem(path) || serverRunningHere(id)
}

// onLocalFilesystem reports whether path is on a disk of this machine, not
// one other machines can share.
func onLocalFilesystem(path string) bool {
	var st unix.Statfs_t
	return unix.Statfs(path, &st) == nil && st.Flags&unix.MNT_LOCAL != 0
}

// serverRunningHere reports whether the server named id runs on this
// machine, by its record in one of this account's runtime directories.
func serverRunningHere(id string) bool {
	var roots []string
	if dir := os.Getenv("REX_RUNTIME_DIR"); dir != "" {
		roots = append(roots, dir)
	}
	if dir := os.Getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(dir) {
		roots = append(roots, filepath.Join(dir, "rex"))
	}
	if dir, err := endpoint.RuntimeRoot(); err == nil {
		roots = append(roots, dir)
	}
	for _, root := range roots {
		rec, err := endpoint.ReadRecord(filepath.Join(root, "servers", id, "runtime.json"))
		if err == nil && rec.PID > 0 && rec.StartID != "" && procinfo.StartID(rec.PID) == rec.StartID {
			return true
		}
	}
	return false
}
