//go:build linux || darwin || freebsd

package rexcontrol

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/lockwo/openrex/internal/endpoint"
)

// ListenLocal listens on a socket that only this account can reach.
func ListenLocal(path string) (net.Listener, error) {
	return ListenSocket(path, 0o600)
}

// ListenSocket listens on the Unix socket at path with permissions mode,
// creating its directory mode 0700 if needed. As on Rex, a directory that
// exists is used as it is, whoever owns it and whatever its mode: the
// socket's own mode and the listener's peer check keep others out. A
// socket that a server still answers on is an error; a stale one is
// replaced. The listener admits this account, and with group bits in mode
// also members of the socket's group: BSD kernels do not check a socket's
// mode on connect, so the listener checks the peer itself.
func ListenSocket(path string, mode os.FileMode) (net.Listener, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("a Unix socket listener needs an absolute path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("creating Unix socket directory: %w", err)
	}
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			c.Close()
			return nil, &InUseError{endpoint.SocketURL(path)}
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("listening on Unix socket: %w", err)
	}
	if err = os.Chmod(path, mode); err != nil {
		l.Close()
		return nil, err
	}
	gid := -1
	if mode&0o060 != 0 {
		if fi, err := os.Stat(path); err == nil {
			gid = int(fi.Sys().(*syscall.Stat_t).Gid)
		}
	}
	return &socketListener{UnixListener: l, gid: gid}, nil
}

type socketListener struct {
	*net.UnixListener
	gid int // the socket's group whose members may connect, or -1
}

// peerConn is a connection whose peer the kernel named.
type peerConn struct {
	net.Conn
	uid, gid uint32
	pid      int
}

func (c *peerConn) principal() any {
	p := rexPrincipal{Kind: "peer", Transport: "unix", Display: fmt.Sprintf("uid %d", c.uid), UID: c.uid, GID: c.gid}
	if c.pid > 0 {
		p.PID = c.pid
	}
	// Linux names an unbound peer "@"; macOS names it nothing.
	if a := c.Conn.RemoteAddr(); a != nil {
		p.RemoteAddr = a.String()
	}
	return p
}

func (l *socketListener) Accept() (net.Conn, error) {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		raw, err := c.SyscallConn()
		if err != nil {
			c.Close()
			continue
		}
		var cred peerCred
		var peerErr error
		if err := raw.Control(func(fd uintptr) { cred, peerErr = peerCredentials(int(fd)) }); err == nil && peerErr == nil && l.admits(cred) {
			return &peerConn{Conn: c, uid: cred.uid, gid: cred.gid, pid: cred.pid}, nil
		}
		c.Close()
	}
}

func (l *socketListener) admits(c peerCred) bool {
	if c.uid == uint32(os.Geteuid()) {
		return true
	}
	if l.gid < 0 {
		return false
	}
	if c.gid == uint32(l.gid) {
		return true
	}
	u, err := user.LookupId(strconv.Itoa(int(c.uid)))
	if err != nil {
		return false
	}
	groups, err := u.GroupIds()
	return err == nil && slices.Contains(groups, strconv.Itoa(l.gid))
}

// ListenRoot listens on a socket that only root may connect to, as a
// login-server:// listener does, or with self also this account, as a
// tailnet-serve:// listener does for a tailscaled that runs as it. Such a
// caller names the user it forwards.
func ListenRoot(path string, self bool) (net.Listener, error) {
	l, err := ListenSocket(path, 0o600)
	if err != nil {
		return nil, err
	}
	return &rootListener{l.(*socketListener), self}, nil
}

type rootListener struct {
	*socketListener
	self bool
}

func (l *rootListener) Accept() (net.Conn, error) {
	for {
		c, err := l.socketListener.UnixListener.AcceptUnix()
		if err != nil {
			return nil, err
		}
		raw, err := c.SyscallConn()
		if err != nil {
			c.Close()
			continue
		}
		var cred peerCred
		var peerErr error
		if err := raw.Control(func(fd uintptr) { cred, peerErr = peerCredentials(int(fd)) }); err == nil && peerErr == nil && (cred.uid == 0 || l.self && cred.uid == uint32(os.Geteuid())) {
			return &peerConn{Conn: c, uid: cred.uid, gid: cred.gid, pid: cred.pid}, nil
		}
		c.Close()
	}
}

const localTransport = "unix"
