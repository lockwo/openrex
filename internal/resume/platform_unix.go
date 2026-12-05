//go:build linux || darwin || freebsd

package resume

import (
	"os"
	"syscall"
)

func safeNode(path string, fi os.FileInfo, private bool) bool {
	s, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || s.Uid != uint32(os.Geteuid()) && s.Uid != 0 {
		return false
	}
	m := fi.Mode()
	if m&os.ModeSymlink != 0 {
		return !private
	} // inspect validates every link target
	if !aclOK(path, private) {
		return false
	}
	if private {
		return s.Uid == uint32(os.Geteuid()) && m.Perm()&0077 == 0
	}
	return m.Perm()&0022 == 0 || m.IsDir() && m&os.ModeSticky != 0 && s.Uid == 0
}
