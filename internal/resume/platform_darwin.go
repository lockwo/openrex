//go:build darwin && cgo

package resume

/*
#include <libproc.h>
#include <sys/acl.h>
#include <sys/proc_info.h>
#include <mach/vm_prot.h>
#include <sys/proc.h>
#include <errno.h>
#include <unistd.h>
#include <stdlib.h>

// Darwin ACLs can grant more than st_mode. Deny-only ACLs (common on home
// directories) are safe. Refuse extended allow entries rather than guessing
// membership in macOS groups or trusting inherited grants.
static int trusted_acl(const char *p) {
    acl_t a = acl_get_file(p, ACL_TYPE_EXTENDED);
    if (!a) return errno == ENOENT;
    acl_entry_t e;
    int slot = ACL_FIRST_ENTRY, ok = 1;
    for (;;) {
        if (acl_get_entry(a, slot, &e) != 0) { ok = (errno == ENOENT || errno == EINVAL); break; }
        acl_tag_t tag;
        if (acl_get_tag_type(e, &tag) || tag != ACL_EXTENDED_DENY) { ok = 0; break; }
        slot = ACL_NEXT_ENTRY;
    }
    acl_free(a);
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
func userID() (string, bool) {
	u, g := os.Getuid(), os.Getgid()
	return strconv.Itoa(u), u != 0 && u == os.Geteuid() && g != 0 && g == os.Getegid() && C.issetugid() == 0
}
func meta(pid int) (process, bool) {
	var b C.struct_proc_bsdinfo
	n := C.proc_pidinfo(C.int(pid), C.PROC_PIDTBSDINFO, 0, unsafe.Pointer(&b), C.int(unsafe.Sizeof(b)))
	sid := C.getsid(C.pid_t(pid))
	u, g := C.uid_t(os.Getuid()), C.gid_t(os.Getgid())
	if n != C.int(unsafe.Sizeof(b)) || int(b.pbi_pid) != pid || sid <= 0 || b.pbi_status == C.SZOMB || b.pbi_flags&(C.PROC_FLAG_PSUGID|C.PROC_FLAG_INEXIT) != 0 || b.e_tdev == ^C.uint32_t(0) || b.pbi_uid != u || b.pbi_ruid != u || b.pbi_svuid != u || b.pbi_gid != g || b.pbi_rgid != g || b.pbi_svgid != g {
		return process{}, false
	}
	return process{pid, int(b.pbi_ppid), int(sid), uint64(b.e_tdev), uint64(b.pbi_start_tvsec)*1000000 + uint64(b.pbi_start_tvusec)}, true
}
