//go:build unix

package privatefs

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func localPath(path string) (string, error) { return path, nil }
func createDir(path string) error           { return os.Mkdir(path, 0700) }

// createTemp relies on os.CreateTemp's mode 0600.
func createTemp(dir, pattern string) (*os.File, error) { return os.CreateTemp(dir, pattern) }

func privateMode(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && fi.Mode().Perm()&0077 == 0
}

func openPrivate(p string, fi os.FileInfo) (*os.File, error) {
	denied := &os.PathError{Op: "private open", Path: p, Err: errPrivate}
	if !privateMode(fi) {
		return nil, denied
	}
	// O_NONBLOCK prevents a substituted FIFO from hanging the process.
	flags := os.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY
	if fi.IsDir() {
		flags |= unix.O_DIRECTORY
	}
	f, err := os.OpenFile(p, flags, 0)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(fi, opened) || !privateMode(opened) || !aclPrivate(f) {
		f.Close()
		return nil, denied
	}
	return f, nil
}
