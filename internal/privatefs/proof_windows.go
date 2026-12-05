package privatefs

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A drive-qualified normal DOS path only. Do not open UNC paths, device
// namespaces, alternate data streams, or names interpreted as DOS devices.
func diskPath(path string) bool {
	if len(path) < 3 || path[1:3] != `:\` || filepath.Clean(path) != path {
		return false
	}
	letter := path[0] | 0x20
	if letter < 'a' || letter > 'z' || strings.ContainsAny(path[3:], `:"<>|?*`) {
		return false
	}
	if len(path) > 3 && !filepath.IsLocal(path[3:]) {
		return false
	}
	for c := range strings.SplitSeq(path[3:], `\`) {
		if strings.HasSuffix(c, ".") || strings.HasSuffix(c, " ") {
			return false
		}
	}
	return true
}

func canonicalHandle(h windows.Handle, path string) bool {
	var small [windows.MAX_PATH]uint16
	buf := small[:]
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil || n == 0 || n > 32768 {
			return false
		}
		if n < uint32(len(buf)) {
			name, ok := strings.CutPrefix(windows.UTF16ToString(buf[:n]), `\\?\`)
			// Case-sensitive directories exist on NTFS. Require the spelling
			// returned by the filesystem, apart from the DOS drive letter.
			return ok && len(name) == len(path) && strings.EqualFold(name[:1], path[:1]) && name[1:] == path[1:]
		}
		if n <= uint32(len(buf)) {
			return false
		}
		buf = make([]uint16, n)
	}
}

// OpenVerified opens the precise NTFS object described by fi. It rejects
// aliases, reparse points and non-local disks. It does not check its ACL.
func OpenVerified(path string, fi os.FileInfo, access uint32) *os.File {
	if fi == nil || !(fi.IsDir() || fi.Mode().IsRegular()) || !diskPath(path) {
		return nil
	}
	root, _ := windows.UTF16PtrFromString(path[:3])
	if windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return nil
	}
	name, err := windows.UTF16PtrFromString(`\\?\` + path)
	if err != nil {
		return nil
	}
	const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	const flags = windows.FILE_FLAG_OPEN_REPARSE_POINT | windows.FILE_FLAG_BACKUP_SEMANTICS
	h, err := windows.CreateFile(name, access|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL, share, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return nil
	}
	f := os.NewFile(uintptr(h), path)
	if localNTFS(h) && canonicalHandle(h, path) {
		if opened, err := f.Stat(); err == nil && matchingNode(fi, opened) {
			return f
		}
	}
	f.Close()
	return nil
}

func localNTFS(h windows.Handle) bool {
	typ, err := windows.GetFileType(h)
	if err != nil || typ != windows.FILE_TYPE_DISK {
		return false
	}
	var fs [32]uint16
	var flags uint32
	err = windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, &flags, &fs[0], uint32(len(fs)))
	return err == nil && flags&windows.FILE_PERSISTENT_ACLS != 0 && windows.UTF16ToString(fs[:]) == "NTFS"
}

func matchingNode(fi, opened os.FileInfo) bool {
	a, ok1 := fi.Sys().(*syscall.Win32FileAttributeData)
	b, ok2 := opened.Sys().(*syscall.Win32FileAttributeData)
	if !ok1 || !ok2 || b.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE) != 0 {
		return false
	}
	if a.FileAttributes != b.FileAttributes || a.CreationTime != b.CreationTime {
		return false
	}
	if !fi.IsDir() && (a.LastWriteTime != b.LastWriteTime || fi.Size() != opened.Size()) {
		return false
	}
	return os.SameFile(fi, opened)
}

var trustedInstaller, _ = windows.StringToSid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")

func privilegedSID(s *windows.SID) bool {
	return s.IsWellKnown(windows.WinLocalSystemSid) || s.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}

// SafeDACL validates the owner and every discretionary grant on h. For a
// private directory, this includes grants inherited by future children.
// The ancestor exception permits creation of siblings, never replacement.
func SafeDACL(h windows.Handle, u *windows.SID, private, dir, ancestor bool) bool {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || sd == nil || !sd.IsValid() || u == nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.IsValid() {
		return false
	}
	systemOwner := privilegedSID(owner) || trustedInstaller != nil && owner.Equals(trustedInstaller)
	if !owner.Equals(u) && (private || !systemOwner) {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil { // Missing and NULL DACLs grant full access.
		return false
	}
	harmless := windows.ACCESS_MASK(windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE | windows.GENERIC_READ | windows.GENERIC_EXECUTE)
	if dir && ancestor {
		// Many C:\ root ACLs let users create new siblings. That cannot
		// replace an existing child. Never allow FILE_DELETE_CHILD, or
		// create rights in a working directory or executable's directory.
		harmless |= windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(dacl, i, &ace) != nil || ace == nil {
			return false
		}
		io := ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE || io && !(private && dir) {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return false
		}
		s := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !s.IsValid() {
			return false
		}
		if s.Equals(u) || privilegedSID(s) || s.IsWellKnown(windows.WinCreatorOwnerRightsSid) {
			continue
		}
		if (io && s.IsWellKnown(windows.WinCreatorOwnerSid)) || (!private && trustedInstaller != nil && s.Equals(trustedInstaller)) {
			continue
		}
		if private || ace.Mask&^harmless != 0 {
			return false
		}
	}
	return true
}
