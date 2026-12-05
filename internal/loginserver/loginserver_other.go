//go:build !linux

package loginserver

import (
	"errors"
	"log/slog"
)

var errUnsupported = errors.New("openrex login-server is supported only on Linux")

// SessionOptions are the flags of "login-server session".
type SessionOptions struct {
	Account, Principal, RemoteAddr, RuntimeRoot, PAMService string
	PAM                                                     bool
	Args                                                    []string
	Log                                                     *slog.Logger
}

// Run fails: OpenRex's login server needs Linux.
func Run(Options) error { return errUnsupported }

// RunSession fails: OpenRex's login server needs Linux.
func RunSession(SessionOptions) (int, error) { return 1, errUnsupported }
