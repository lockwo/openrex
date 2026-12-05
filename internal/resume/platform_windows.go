package resume

import (
	"os"
	"sync"
	"unsafe"

	"github.com/lockwo/openrex/internal/privatefs"
	"github.com/lockwo/openrex/internal/procinfo"
	"golang.org/x/sys/windows"
)

// The server never impersonates the reporting process. Check primary kernel
// tokens, not environment variables, account names, or a thread pseudo-token.
func ordinaryAccount(t windows.Token) *windows.SID {
	var value, n uint32
	for _, field := range []struct{ class, want uint32 }{
		{windows.TokenType, windows.TokenPrimary}, {windows.TokenElevation, 0},
		{windows.TokenUIAccess, 0}, {29, 0}, // TokenIsAppContainer
	} {
		if err := windows.GetTokenInformation(t, field.class, (*byte)(unsafe.Pointer(&value)), 4, &n); err != nil || n != 4 || value != field.want {
			return nil
		}
	}
	var il struct {
		windows.Tokenmandatorylabel
		sid [68]byte // SECURITY_MAX_SID_SIZE
	}
	err := windows.GetTokenInformation(t, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&il)), uint32(unsafe.Sizeof(il)), &n)
	if err != nil || il.Label.Sid == nil || !il.Label.Sid.IsWellKnown(windows.WinMediumLabelSid) {
		return nil
	}
	// The empty TOKEN_GROUPS header fits. A larger result cannot be empty.
	var restricted windows.Tokengroups
	err = windows.GetTokenInformation(t, windows.TokenRestrictedSids, (*byte)(unsafe.Pointer(&restricted)), uint32(unsafe.Sizeof(restricted)), &n)
	if err != nil || n < 4 || restricted.GroupCount != 0 {
		return nil
	}
	u, err := t.GetTokenUser()
	if err != nil || u.User.Sid == nil || !u.User.Sid.IsValid() {
		return nil
	}
	sid := u.User.Sid
	if sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinLocalServiceSid) || sid.IsWellKnown(windows.WinNetworkServiceSid) {
		return nil
	}
	return sid
}

var callerSID = sync.OnceValue(func() *windows.SID { return ordinaryAccount(windows.GetCurrentProcessToken()) })

func userID() (string, bool) {
	if u := callerSID(); u != nil {
		s := u.String()
		return s, s != ""
	}
	return "", false
}

func childHandle(pid int) (windows.Handle, process, bool) {
	u := callerSID()
	if u == nil || pid <= 0 || uint64(pid) > 1<<32-1 {
		return 0, process{}, false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return 0, process{}, false
	}
	if p, ok := childInfo(h, pid, u); ok {
		return h, p, true
	}
	windows.CloseHandle(h)
	return 0, process{}, false
}

func childInfo(h windows.Handle, pid int, u *windows.SID) (process, bool) {
	var b windows.PROCESS_BASIC_INFORMATION
	err := windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&b), uint32(unsafe.Sizeof(b)), nil)
	if err != nil || b.UniqueProcessId != uintptr(pid) {
		return process{}, false
	}
	// A process outside every terminal job belongs to the terminal of its
	// nearest ancestor in one when, as Rex allows, that job's members may
	// start children outside it.
	root := procinfo.TerminalJob(h)
	if root == 0 {
		root = procinfo.TerminalAncestor(pid)
	}
	if root == 0 {
		if b.InheritedFromUniqueProcessId != uintptr(os.Getpid()) {
			return process{}, false
		}
		root = pid
	}
	var token windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token) != nil {
		return process{}, false
	}
	defer token.Close()
	if owner := ordinaryAccount(token); owner == nil || !owner.Equals(u) {
		return process{}, false
	}
	var created, exit, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exit, &kernel, &user) != nil {
		return process{}, false
	}
	start := uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)
	state, err := windows.WaitForSingleObject(h, 0)
	if err != nil || state != uint32(windows.WAIT_TIMEOUT) || start == 0 {
		return process{}, false
	}
	// Job membership is the Windows terminal boundary. Keep the real
	// parent so owns still verifies a live ancestry chain to the root.
	return process{pid: pid, parent: int(b.InheritedFromUniqueProcessId), sid: root, tty: 1, start: start}, true
}

func meta(pid int) (process, bool) {
	h, p, ok := childHandle(pid)
	if ok {
		windows.CloseHandle(h)
	}
	return p, ok
}

func checkNode(path string, fi os.FileInfo, private, ancestor bool, access uint32) bool {
	u := callerSID()
	if u == nil {
		return false
	}
	f := privatefs.OpenVerified(path, fi, access)
	if f == nil {
		return false
	}
	defer f.Close()
	return privatefs.SafeDACL(windows.Handle(f.Fd()), u, private, fi.IsDir(), ancestor)
}

func safeNode(path string, fi os.FileInfo, private bool) bool {
	return checkNode(path, fi, private, !private, 0)
}
