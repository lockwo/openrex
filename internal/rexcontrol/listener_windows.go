//go:build windows

package rexcontrol

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/lockwo/openrex/internal/endpoint"
	"golang.org/x/sys/windows"
)

// ListenLocal listens on a named pipe that only this account can open.
func ListenLocal(path string) (net.Listener, error) {
	const prefix = `\\.\pipe\`
	name, ok := strings.CutPrefix(strings.ToLower(path), prefix)
	if !ok || name == "" || strings.ContainsAny(name, `\/:`) {
		return nil, errors.New(`a named pipe listener needs a local \\.\pipe\NAME`)
	}
	owner, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	// No inherited ACEs. Deny network logons and allow the account running
	// this daemon. The pipe is never a substitute for an open TCP listener.
	acl := "D:P(D;;GA;;;NU)(A;;GA;;;" + owner.User.Sid.String() + ")"
	// A server with administrator rights admits only programs that have
	// them too: the high integrity label keeps others from writing.
	if windows.GetCurrentProcessToken().IsElevated() {
		acl += "S:(ML;;NW;;;HI)"
	}
	l, err := winio.ListenPipe(path, &winio.PipeConfig{SecurityDescriptor: acl, InputBufferSize: 65536, OutputBufferSize: 65536})
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_PIPE_BUSY) {
		return nil, &InUseError{path}
	}
	return l, err
}

// ListenSocket listens on a Unix socket. Windows has no peer credentials
// for one, so the socket's directory must keep other accounts out.
func ListenSocket(path string, _ os.FileMode) (net.Listener, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("a Unix socket listener needs an absolute path")
	}
	if _, err := os.Lstat(path); err == nil {
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			c.Close()
			return nil, &InUseError{endpoint.SocketURL(path)}
		}
		_ = os.Remove(path)
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listening on Unix socket: %w", err)
	}
	return l, nil
}

// ListenRoot is for the login server, which Windows does not have.
func ListenRoot(string, bool) (net.Listener, error) {
	return nil, errors.New("login-server listeners are not available on Windows")
}

const localTransport = "named_pipe"
