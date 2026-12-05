//go:build freebsd && cgo

package resume

/*
#include <sys/types.h>
#include <sys/param.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/proc.h>
#include <sys/acl.h>
#include <unistd.h>
#include <stdlib.h>
#include <errno.h>

static int process_info(int pid, struct kinfo_proc *p) {
    int mib[] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };
    size_t len = sizeof(*p);
    return sysctl(mib, 4, p, &len, NULL, 0) == 0 && len == sizeof(*p) && p->ki_pid == pid && p->ki_stat != SZOMB;
}
static int trusted_acl(const char *p) {
    errno = 0;
    long nfs4 = pathconf(p, _PC_ACL_NFS4);
    if (nfs4 < 0 && errno != EINVAL && errno != EOPNOTSUPP) return 0;
    if (nfs4 <= 0) return 1; // POSIX.1e access ACL mask reflected in st_mode
    acl_t acl = acl_get_file(p, ACL_TYPE_NFS4);
    int trivial = 0;
    if (!acl) return 0;
    int ok = acl_is_trivial_np(acl, &trivial) == 0 && trivial;
    acl_free(acl);
    return ok;
}
*/
import "C"

import (
	"os"
	"strconv"
	"unsafe"
)

func aclOK(path string, _ bool) bool {
	p := C.CString(path)
	defer C.free(unsafe.Pointer(p))
	return C.trusted_acl(p) != 0
}
func ordinaryImage(string) bool { return true }
func userID() (string, bool) {
	u, g := os.Getuid(), os.Getgid()
	return strconv.Itoa(u), u != 0 && u == os.Geteuid() && g != 0 && g == os.Getegid() && C.issetugid() == 0
}
func meta(pid int) (process, bool) {
	var p C.struct_kinfo_proc
	u, g := C.uid_t(os.Getuid()), C.gid_t(os.Getgid())
	if C.process_info(C.int(pid), &p) == 0 || p.ki_jid != 0 || p.ki_flag&C.P_SUGID != 0 || p.ki_sid <= 0 || uint64(p.ki_tdev) == ^uint64(0) || p.ki_uid != u || p.ki_ruid != u || p.ki_svuid != u || p.ki_rgid != g || p.ki_svgid != g || p.ki_ngroups == 0 || p.ki_groups[0] != g {
		return process{}, false
	}
	return process{pid, int(p.ki_ppid), int(p.ki_sid), uint64(p.ki_tdev), uint64(p.ki_start.tv_sec)*1000000 + uint64(p.ki_start.tv_usec)}, true
}
