//go:build !darwin && !linux && !freebsd && !windows

package rexcontrol

import (
	"errors"
	"net"
	"os"
)

const localTransport = ""

var errNoSockets = errors.New("Rex control sockets are not supported on this OS")

func ListenLocal(string) (net.Listener, error)               { return nil, errNoSockets }
func ListenSocket(string, os.FileMode) (net.Listener, error) { return nil, errNoSockets }
func ListenRoot(string, bool) (net.Listener, error)          { return nil, errNoSockets }
