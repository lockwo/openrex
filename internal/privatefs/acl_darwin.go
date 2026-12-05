package privatefs

import (
	"encoding/binary"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// fgetattrlist returns the vnode's extended security on the same fd we will
// read. sys/attr.h defines the attrreference; sys/kauth.h defines kauth_filesec
// and kauth_ace. Deny-only ACLs (common on user directories) are harmless.
func aclPrivate(f *os.File) bool {
	a := unix.Attrlist{Bitmapcount: unix.ATTR_BIT_MAP_COUNT, Commonattr: unix.ATTR_CMN_EXTENDED_SECURITY}
	const header, entry, maxEntries = 44, 24, 128
	var buf [12 + header + entry*maxEntries]byte
	_, _, err := unix.Syscall6(unix.SYS_FGETATTRLIST, f.Fd(), uintptr(unsafe.Pointer(&a)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
	if err != 0 {
		return false
	}
	u32 := binary.NativeEndian.Uint32
	n := u32(buf[:4]) // size including the length itself
	if n < 12 || n > uint32(len(buf)) {
		return false
	}
	off, size := u32(buf[4:8]), u32(buf[8:12])
	if size == 0 {
		return true // explicit empty attrreference: no ACL
	}
	if off < 8 || off > n-4 || size > n-4-off || size < header {
		return false
	}
	acl := buf[4+off : 4+off+size]
	if u32(acl[:4]) != 0x012cc16d { // KAUTH_FILESEC_MAGIC
		return false
	}
	count := u32(acl[36:40])
	if count == ^uint32(0) { // KAUTH_FILESEC_NOACL
		return size == header
	}
	if count > maxEntries || size != header+entry*count {
		return false
	}
	for i := uint32(0); i < count; i++ {
		if u32(acl[header+entry*i+16:])&0xf != 2 { // KAUTH_ACE_DENY
			return false
		}
	}
	return true
}
