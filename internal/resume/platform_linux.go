package resume

import (
	"bytes"
	"errors"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Linux POSIX ACLs expose their effective group/other access in st_mode.
func aclOK(string, bool) bool { return true }
func ordinaryImage(path string) bool {
	_, err := unix.Lgetxattr(path, "security.capability", nil)
	return errors.Is(err, unix.ENODATA) || errors.Is(err, unix.EOPNOTSUPP)
}

// Include saved/fs IDs and permitted/ambient caps, not just geteuid. A
// setuid process that temporarily dropped privilege cannot authorize resume.
func credentials(dir string) bool {
	b, err := os.ReadFile(dir + "/status")
	if err != nil {
		return false
	}
	uid, gid := strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid())
	if uid == "0" || gid == "0" {
		return false
	}
	u, g, prm, eff := false, false, false, false
	for l := range strings.SplitSeq(string(b), "\n") {
		key, value, _ := strings.Cut(l, ":")
		switch key {
		case "Uid", "Gid":
			want := uid
			if key == "Gid" {
				want = gid
			}
			ids := strings.Fields(value)
			if len(ids) != 4 {
				return false
			}
			for _, id := range ids {
				if id != want {
					return false
				}
			}
			if key == "Uid" {
				u = true
			} else {
				g = true
			}
		case "CapPrm", "CapEff", "CapAmb":
			caps, err := strconv.ParseUint(strings.TrimSpace(value), 16, 64)
			if err != nil || caps != 0 {
				return false
			}
			if key == "CapPrm" {
				prm = true
			}
			if key == "CapEff" {
				eff = true
			}
		}
	}
	return u && g && prm && eff
}
func userID() (string, bool) { return strconv.Itoa(os.Getuid()), credentials("/proc/self") }

func meta(pid int) (p process, ok bool) {
	dir := "/proc/" + strconv.Itoa(pid)
	b, err := os.ReadFile(dir + "/stat")
	if err != nil || !credentials(dir) {
		return
	}
	// comm is parenthesized and may contain spaces and ')' bytes.
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 20 || f[0] == "Z" || f[0] == "X" {
		return
	}
	ppid, ep := strconv.Atoi(f[1])
	sid, es := strconv.Atoi(f[3])
	tty, et := strconv.ParseInt(f[4], 10, 32)
	start, eb := strconv.ParseUint(f[19], 10, 64)
	return process{pid, ppid, sid, uint64(tty), start}, ep == nil && es == nil && et == nil && eb == nil
}
