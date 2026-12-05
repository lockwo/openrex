//go:build linux || freebsd

package endpoint

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// unusableRuntimeDir says why XDG_RUNTIME_DIR, dir, cannot hold the
// server's socket, or "" when it can: it must exist, belong to this
// account and have mode 0700.
func unusableRuntimeDir(dir string) string {
	fi, err := os.Stat(dir)
	if err != nil {
		return "which does not exist"
	}
	if !fi.IsDir() {
		return "which is not a directory"
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Sprintf("which belongs to uid %d, not to you (uid %d)", st.Uid, os.Getuid())
	}
	if mode := fi.Mode().Perm(); mode != 0o700 {
		return fmt.Sprintf("which has mode %04o, not 0700", mode)
	}
	return ""
}

// RuntimeFallback explains, as Rex does, why the runtime directory is not
// in XDG_RUNTIME_DIR, when that variable names a directory that cannot be
// used. It is "" otherwise.
func RuntimeFallback() string {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if os.Getenv("REX_RUNTIME_DIR") != "" || dir == "" || !filepath.IsAbs(dir) {
		return ""
	}
	why := unusableRuntimeDir(dir)
	if why == "" {
		return ""
	}
	root, err := RuntimeRoot()
	if err != nil {
		return ""
	}
	return fmt.Sprintf("OpenRex uses the XDG runtime directory only if it is yours and has mode 0700. XDG_RUNTIME_DIR is %s, %s. So OpenRex uses %s instead.", dir, why, root)
}
