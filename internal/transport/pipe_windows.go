package transport

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// dialPipe dials a named pipe and checks who owns it. The server's pipe has
// a predictable name, so another account on the machine could create it
// first and pose as the server. The owner of a pipe is its creator's default
// owner, which another account cannot set to this one.
func dialPipe(ctx context.Context, path string) (net.Conn, error) {
	// DialPipeContext asks for GENERIC_READ, which includes READ_CONTROL.
	c, err := winio.DialPipeContext(ctx, path)
	if err != nil {
		return nil, err
	}
	f, ok := c.(interface{ Fd() uintptr })
	if !ok {
		c.Close()
		return nil, errors.New("the named pipe has no handle to check its owner with")
	}
	owner, err := pipeOwner(windows.Handle(f.Fd()))
	if err == nil {
		var me *windows.Tokenuser
		if me, err = windows.GetCurrentProcessToken().GetTokenUser(); err == nil {
			err = trustedOwner(path, owner, me.User.Sid)
		}
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// pipeOwner is the owner of the pipe h.
func pipeOwner(h windows.Handle) (*windows.SID, error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, fmt.Errorf("reading the named pipe's owner: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return nil, fmt.Errorf("reading the named pipe's owner: %w", err)
	}
	return owner, nil
}

// trustedOwner accepts a pipe owned by this account (a server it started),
// by BUILTIN\Administrators (the default owner of what an elevated
// administrator's server creates; an administrator can take over the
// account anyway) or by LocalSystem, and refuses any other owner.
func trustedOwner(path string, owner, me *windows.SID) error {
	if owner == nil {
		return fmt.Errorf("refusing the named pipe %s: it has no owner", path)
	}
	if windows.EqualSid(owner, me) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) || owner.IsWellKnown(windows.WinLocalSystemSid) {
		return nil
	}
	return fmt.Errorf("refusing the named pipe %s: another account (%s) owns it, not this account's server", path, owner)
}
