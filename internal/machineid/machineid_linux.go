package machineid

import (
	"os"

	"golang.org/x/sys/unix"
)

// platformID is the systemd or D-Bus machine ID.
func platformID() string {
	return firstID("/etc/machine-id", "/var/lib/dbus/machine-id")
}

// firstID is the first of paths that holds a machine ID and is not a mount
// point of its own, as Rex reads them: a file mounted over the machine's
// own is another machine's, such as the host's that a container shares.
func firstID(paths ...string) string {
	for _, path := range paths {
		b, err := os.ReadFile(path)
		if err != nil || normalize(string(b)) == "" || mountedOver(path) {
			continue
		}
		return string(b)
	}
	return ""
}

// mountedOver reports whether path, followed through links, is the root
// of a mount.
func mountedOver(path string) bool {
	var st unix.Statx_t
	if unix.Statx(unix.AT_FDCWD, path, 0, unix.STATX_BASIC_STATS, &st) != nil {
		return false
	}
	return st.Attributes_mask&st.Attributes&unix.STATX_ATTR_MOUNT_ROOT != 0
}
