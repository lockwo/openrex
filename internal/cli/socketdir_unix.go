//go:build !windows

package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// checkSocketDir refuses, as Rex does, to start a server whose socket at
// path would go in a directory this account may not create files in: the
// socket's directory, or the nearest one above it when it does not exist
// yet. Who owns the directory and its mode do not matter otherwise.
func checkSocketDir(path string) error {
	dir := filepath.Dir(path)
	for {
		if _, err := os.Stat(dir); err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir = parent
	}
	if err := unix.Access(dir, unix.W_OK); err != nil {
		// Rex names the failure "permission denied" whether the kernel
		// said EACCES or, as macOS does for some system directories, EPERM.
		if errors.Is(err, fs.ErrPermission) {
			err = fs.ErrPermission
		}
		return fmt.Errorf("cannot start an OpenRex server at %s: this user may not create files in %s: %w", path, dir, err)
	}
	return nil
}
