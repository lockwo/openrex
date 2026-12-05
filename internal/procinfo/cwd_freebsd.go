package procinfo

import (
	"bytes"
	"encoding/binary"

	"golang.org/x/sys/unix"
)

// A struct kinfo_file is 1392 bytes (KINFO_FILE_SIZE) on every
// architecture: kf_fd is its third int, and it ends with kf_path[PATH_MAX].
const (
	kinfoFileFD   = 8
	kinfoFilePath = 1392 - 1024
)

// cwd reads pid's working directory from the kern.proc.cwd sysctl.
func cwd(pid int) string {
	b, err := unix.SysctlRaw("kern.proc.cwd", pid)
	// kf_fd is KF_FD_TYPE_CWD.
	if err != nil || len(b) <= kinfoFilePath || int32(binary.NativeEndian.Uint32(b[kinfoFileFD:])) != -1 {
		return ""
	}
	b = b[kinfoFilePath:]
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}
