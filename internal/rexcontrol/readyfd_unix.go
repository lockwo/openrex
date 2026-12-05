//go:build linux || darwin || freebsd

package rexcontrol

import (
	"encoding/json"
	"os"
	"strconv"
	"syscall"
)

// ReadyFD takes the descriptor named by REX_SERVER_READY_FD, on which a
// server tells whoever started it, such as the login server, that it is
// ready. The variable is removed so that terminals never see it. It returns
// nil when the variable is unset or names no descriptor.
func ReadyFD() *os.File {
	v, ok := os.LookupEnv("REX_SERVER_READY_FD")
	if !ok {
		return nil
	}
	os.Unsetenv("REX_SERVER_READY_FD")
	fd, err := strconv.Atoi(v)
	if err != nil || fd < 3 {
		return nil
	}
	// Terminals that a restored session starts before the server is ready
	// must not keep the descriptor open.
	syscall.CloseOnExec(fd)
	return os.NewFile(uintptr(fd), "ready")
}

// ReportReady writes the ready line to f and closes it: the server's
// process ID, primary endpoint and instance ID, as one JSON object.
func ReportReady(f *os.File, endpoint, instance string) error {
	if f == nil {
		return nil
	}
	defer f.Close()
	b, err := json.Marshal(struct {
		PID        int    `json:"pid"`
		Endpoint   string `json:"endpoint"`
		InstanceID string `json:"instance_id"`
	}{os.Getpid(), endpoint, instance})
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	return err
}
