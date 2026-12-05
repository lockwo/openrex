// Package streamrelay holds the rules Rex applies alike to the end of a
// tunnel the server listens on and to the end rex forward listens on: how
// a TCP address or Unix socket is taken, and how a failure reads.
package streamrelay

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// relayError prefixes a failure as Rex's streamrelay package does, keeping
// what it wraps visible to errors.Is.
type relayError struct{ err error }

func (e *relayError) Error() string { return "streamrelay: " + e.err.Error() }
func (e *relayError) Unwrap() error { return e.err }

// ErrNotSocket and ErrTooLong are the socket paths a listen refuses.
var (
	ErrNotSocket = errors.New("the path exists and is not a socket")
	ErrTooLong   = errors.New("the socket path is too long")
)

func wrap(err error) error {
	if err == nil {
		return nil
	}
	return &relayError{err}
}

// CheckSocketPath refuses a socket path longer than a socket address
// holds.
func CheckSocketPath(p string) error {
	if len(p) > MaxSocketPath {
		return wrap(fmt.Errorf("%w: %q is %d bytes and the limit is %d", ErrTooLong, p, len(p), MaxSocketPath))
	}
	return nil
}

// InUse is the failure for a socket something already listens on.
func InUse(p string) error {
	return wrap(&net.OpError{Op: "listen", Net: "unix", Addr: &net.UnixAddr{Name: p, Net: "unix"}, Err: os.NewSyscallError("bind", syscall.EADDRINUSE)})
}

// ListenUnix listens on the socket p so that only its owner can connect,
// making the directories above it. A socket nothing listens on, which a
// killed program leaves behind, is replaced; one in use, or any other file,
// is left alone.
func ListenUnix(p string) (net.Listener, error) {
	if err := CheckSocketPath(p); err != nil {
		return nil, err
	}
	switch fi, err := os.Lstat(p); {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return nil, wrap(fmt.Errorf("creating Unix socket directory: %w", err))
		}
	case err != nil:
		return nil, wrap(fmt.Errorf("inspecting the socket path: %w", err))
	case fi.Mode()&fs.ModeSocket == 0:
		return nil, wrap(fmt.Errorf("%w: %s", ErrNotSocket, p))
	default:
		if c, err := net.DialTimeout("unix", p, time.Second); err == nil {
			c.Close()
			return nil, InUse(p)
		}
		_ = os.Remove(p)
	}
	ln, err := net.Listen("unix", p)
	if err != nil {
		if errors.Is(err, syscall.EADDRINUSE) {
			return nil, wrap(err)
		}
		return nil, wrap(fmt.Errorf("listening on Unix socket: %w", err))
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := os.Chmod(p, 0o600); err != nil {
		ln.Close()
		_ = os.Remove(p)
		return nil, wrap(fmt.Errorf("securing Unix socket: %w", err))
	}
	return ln, nil
}

// ListenTCP listens on addr. An unspecified address listens on every
// interface of both IP versions, as Rex does for * and 0.0.0.0.
func ListenTCP(addr string) (net.Listener, error) {
	if host, port, err := net.SplitHostPort(addr); err == nil {
		if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
			addr = net.JoinHostPort("", port)
		}
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, wrap(err)
	}
	return ln, nil
}
