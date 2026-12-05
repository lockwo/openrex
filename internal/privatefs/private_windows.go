package privatefs

import (
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func localPath(path string) (string, error) {
	p, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if !diskPath(p) {
		return "", &os.PathError{Op: "local path", Path: path, Err: os.ErrInvalid}
	}
	root, _ := windows.UTF16PtrFromString(p[:3])
	if windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return "", &os.PathError{Op: "local drive", Path: path, Err: os.ErrInvalid}
	}
	return p, nil
}

// privateDescriptor owns a new node by the current user and grants only it,
// SYSTEM and Administrators, with the inheritance flags inherit.
func privateDescriptor(inherit string) (*windows.SecurityAttributes, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid := u.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;" + inherit + ";FA;;;" + sid + ")(A;" + inherit + ";FA;;;SY)(A;" + inherit + ";FA;;;BA)")
	if err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return sa, nil
}

func createDir(path string) error {
	// A protected inheritable DACL is set atomically at creation. Do not
	// trust Mkdir's mode on Windows or change ACLs on a pre-existing node.
	sa, err := privateDescriptor("OICI")
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(`\\?\` + path)
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(p, sa); err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	return nil
}

// createTemp sets the owner and DACL at creation, as createDir does. An
// elevated token's default owner is the Administrators group, which
// openPrivate rightly refuses.
func createTemp(dir, pattern string) (*os.File, error) {
	sa, err := privateDescriptor("")
	if err != nil {
		return nil, err
	}
	prefix, suffix := pattern, ""
	if i := strings.LastIndexByte(pattern, '*'); i >= 0 {
		prefix, suffix = pattern[:i], pattern[i+1:]
	}
	const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	for range 10000 {
		name := filepath.Join(dir, prefix+strconv.FormatUint(uint64(rand.Uint32()), 10)+suffix)
		p, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return nil, err
		}
		h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, share, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err == windows.ERROR_FILE_EXISTS {
			continue
		}
		if err != nil {
			return nil, &os.PathError{Op: "createtemp", Path: name, Err: err}
		}
		return os.NewFile(uintptr(h), name), nil
	}
	return nil, &os.PathError{Op: "createtemp", Path: filepath.Join(dir, pattern), Err: os.ErrExist}
}

func openPrivate(p string, fi os.FileInfo) (*os.File, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	var access uint32
	if !fi.IsDir() {
		access = windows.GENERIC_READ
	}
	f := OpenVerified(p, fi, access)
	if f != nil {
		if SafeDACL(windows.Handle(f.Fd()), u.User.Sid, true, fi.IsDir(), false) {
			return f, nil
		}
		f.Close()
	}
	return nil, &os.PathError{Op: "private open", Path: p, Err: errPrivate}
}
