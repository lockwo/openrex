//go:build linux || darwin || freebsd

package rexcontrol

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// Inherited is a socket systemd passed to the server (socket activation).
type Inherited struct {
	Path string
	FD   int
	Name string
	l    *net.UnixListener
}

// Describe names the socket as Rex's errors do.
func (s Inherited) Describe() string {
	return fmt.Sprintf("unix socket %s (descriptor %d, name %q)", s.Path, s.FD, s.Name)
}

// InheritedSockets takes the sockets systemd passed through LISTEN_FDS, and
// clears the variables so that terminals do not inherit them.
func InheritedSockets() ([]Inherited, error) {
	defer func() {
		for _, v := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
			os.Unsetenv(v)
		}
	}()
	if pid, err := strconv.Atoi(os.Getenv("LISTEN_PID")); err != nil || pid != os.Getpid() {
		return nil, nil
	}
	n, err := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	if err != nil || n <= 0 {
		return nil, nil
	}
	names := strings.Split(os.Getenv("LISTEN_FDNAMES"), ":")
	var out []Inherited
	for i := range n {
		fd := 3 + i
		syscall.CloseOnExec(fd)
		name := "unknown"
		if i < len(names) && names[i] != "" {
			name = names[i]
		}
		f := os.NewFile(uintptr(fd), name)
		l, err := net.FileListener(f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("systemd passed descriptor %d (name %q), which is not listening for connections. Remove Accept=yes from the socket unit, because Rex accepts its own connections", fd, name)
		}
		ul, ok := l.(*net.UnixListener)
		if !ok || ul.Addr().String() == "" {
			l.Close()
			return nil, fmt.Errorf("systemd passed descriptor %d (name %q), which Rex cannot serve. Rex accepts only listening stream sockets on a path or a TCP port (ListenStream=)", fd, name)
		}
		ul.SetUnlinkOnClose(false) // systemd owns the socket file
		out = append(out, Inherited{Path: ul.Addr().String(), FD: fd, Name: name, l: ul})
	}
	return out, nil
}

// Adopt serves an inherited socket with the same peer checks as a socket
// the server creates itself.
func (s Inherited) Adopt() (net.Listener, error) {
	if s.l == nil {
		return nil, errors.New("socket already adopted")
	}
	gid := -1
	if fi, err := os.Stat(s.Path); err == nil && fi.Mode().Perm()&0o060 != 0 {
		gid = int(fi.Sys().(*syscall.Stat_t).Gid)
	}
	return &socketListener{UnixListener: s.l, gid: gid}, nil
}

// Close releases an inherited socket that no endpoint took.
func (s Inherited) Close() error { return s.l.Close() }

// NotifyReady tells systemd that the server accepts clients, when systemd
// asked to be told (Type=notify).
func NotifyReady() error {
	addr := os.Getenv("NOTIFY_SOCKET")
	if addr == "" {
		return nil
	}
	os.Unsetenv("NOTIFY_SOCKET")
	if strings.HasPrefix(addr, "@") {
		addr = "\x00" + addr[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: addr, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte("READY=1"))
	return err
}
