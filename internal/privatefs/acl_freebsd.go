package privatefs

import (
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

func aclPrivate(f *os.File) bool {
	const pcACLNFS4 = 64 // _PC_ACL_NFS4, sys/unistd.h
	nfs4, err := unix.Fpathconf(int(f.Fd()), pcACLNFS4)
	if err == unix.EINVAL || err == unix.EOPNOTSUPP || err == nil && nfs4 == 0 {
		return true // POSIX.1e effective grants are masked by st_mode.
	}
	if err != nil || nfs4 < 0 {
		return false
	}
	// __acl_get_fd takes the public kernel ABI from sys/acl.h. A trivial
	// ZFS ACL can grant everyone permission to inspect attributes/ACLs
	// even with mode 0600. Never grant access to data, writes or execution.
	const maxEntries = 254
	var acl struct {
		max, count uint32
		spare      [4]int32
		entries    [maxEntries]struct {
			tag, id, perm uint32
			kind, flags   uint16
		}
	}
	acl.max = maxEntries
	const aclTypeNFS4 = 4
	_, _, errno := unix.Syscall(unix.SYS___ACL_GET_FD, f.Fd(), aclTypeNFS4, uintptr(unsafe.Pointer(&acl)))
	if errno != 0 || acl.count > maxEntries {
		return false
	}
	const owner, allow, deny = 1, 0x100, 0x200
	const metadata = 0x40 | 0x200 | 0x1000 | 0x8000 // named attributes, attributes, ACL, synchronize
	for _, e := range acl.entries[:acl.count] {
		if e.kind != deny && (e.kind != allow || e.tag != owner && e.perm&^metadata != 0) {
			return false
		}
	}
	return true
}
