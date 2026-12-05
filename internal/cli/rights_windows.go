package cli

import (
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procCreateRestrictedToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")

const (
	disableMaxPrivilege = 0x1
	luaToken            = 0x4
)

// limitRights gives a server that this command launches the rights of a
// normal sign-in, even from a terminal opened with Run as administrator:
// a restricted copy of this process's token at medium integrity.
func limitRights(cmd *exec.Cmd) error {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_ADJUST_DEFAULT|windows.TOKEN_ADJUST_SESSIONID, &token); err != nil {
		return fmt.Errorf("reducing the server's rights: %w", err)
	}
	defer token.Close()
	if !token.IsElevated() {
		return nil
	}
	var restricted windows.Token
	if r, _, err := procCreateRestrictedToken.Call(uintptr(token), disableMaxPrivilege|luaToken, 0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&restricted))); r == 0 {
		return fmt.Errorf("reducing the server's rights: %w", err)
	}
	medium, err := windows.CreateWellKnownSid(windows.WinMediumLabelSid)
	if err != nil {
		restricted.Close()
		return fmt.Errorf("reducing the server's rights: %w", err)
	}
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: medium, Attributes: windows.SE_GROUP_INTEGRITY}}
	if err := windows.SetTokenInformation(restricted, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&label)), uint32(unsafe.Sizeof(label))+windows.GetLengthSid(medium)); err != nil {
		restricted.Close()
		return fmt.Errorf("reducing the server's rights: %w", err)
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	// The child holds its own reference; this one goes once it has started.
	cmd.SysProcAttr.Token = syscall.Token(restricted)
	return nil
}
