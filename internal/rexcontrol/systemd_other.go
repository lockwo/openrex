//go:build !(linux || darwin || freebsd)

package rexcontrol

import (
	"errors"
	"net"
	"os"
)

// Inherited is a socket systemd passed to the server. Only Unix systems
// have systemd sockets.
type Inherited struct {
	Path string
	FD   int
	Name string
}

func (s Inherited) Describe() string { return "" }

func InheritedSockets() ([]Inherited, error) { return nil, nil }
func (Inherited) Adopt() (net.Listener, error) {
	return nil, errors.New("systemd sockets are not supported on this OS")
}
func (Inherited) Close() error { return nil }

// NotifyReady does nothing without systemd.
func NotifyReady() error { return nil }

// ReadyFD has no ready descriptor to take here.
func ReadyFD() *os.File { return nil }

// ReportReady does nothing without a ready descriptor.
func ReportReady(*os.File, string, string) error { return nil }
