package main

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/lockwo/openrex/internal/cli"
	"github.com/lockwo/openrex/internal/endpoint"
	"github.com/lockwo/openrex/internal/serverlog"
	"github.com/lockwo/openrex/internal/settings"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
)

// stopGrace is how long the service gives the server to save its sessions
// once Windows asks it to stop.
const stopGrace = 15 * time.Second

// runAsService runs server run under the Service Control Manager when the
// Windows Service started it. It reports false otherwise.
func runAsService(o cli.ServeOptions) (bool, error) {
	if ok, err := svc.IsWindowsService(); err != nil || !ok {
		return false, nil
	}
	name, _, err := cli.WindowsService()
	if err != nil {
		return true, err
	}
	return true, svc.Run(name, &service{o: o})
}

type service struct{ o cli.ServeOptions }

// Execute runs the server, with its output in the log that openrex server
// logs reads, cleared before it grows past 50MiB, and reports to the
// Application event log.
func (s *service) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	elog, _ := eventlog.Open(cli.EventSource)
	report := func(id uint32, msg string, failed bool) {
		if elog == nil {
			return
		}
		if failed {
			_ = elog.Error(id, msg)
		} else {
			_ = elog.Info(id, msg)
		}
	}
	if elog != nil {
		defer elog.Close()
	}
	status <- svc.Status{State: svc.StartPending}
	report(1, "The service is starting", false)
	if err := s.useLog(); err != nil {
		report(5, "The service stopped with an error: "+err.Error(), true)
		return true, 1
	}
	done := make(chan struct{})
	result := make(chan error, 1)
	go func() { result <- serveUntil(s.o, done) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	report(2, "The service is running", false)
	var err error
loop:
	for {
		select {
		case err = <-result:
			break loop
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				report(3, "Windows asked the service to stop", false)
				status <- svc.Status{State: svc.StopPending, WaitHint: uint32(stopGrace / time.Millisecond)}
				close(done)
				select {
				case err = <-result:
				case <-time.After(stopGrace):
					err = errors.New("the server did not stop within 15 seconds")
				}
				break loop
			}
		}
	}
	if err != nil {
		report(5, "The service stopped with an error: "+err.Error(), true)
		return true, 1
	}
	report(4, "The service stopped", false)
	return false, 0
}

// useLog points the server's output at the log of its endpoint below the
// state directory, the one openrex server logs reads.
func (s *service) useLog() error {
	state := s.o.StateDir
	if state == "" {
		dir, err := settings.Dir()
		if err != nil {
			return err
		}
		state = filepath.Join(dir, "state")
	}
	path := cli.ServerLog(state, endpoint.SocketURL(s.o.Listen.Path))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := serverlog.Open(path)
	if err != nil {
		return err
	}
	if err := windows.SetStdHandle(windows.STD_ERROR_HANDLE, windows.Handle(f.Fd())); err != nil {
		return err
	}
	_ = windows.SetStdHandle(windows.STD_OUTPUT_HANDLE, windows.Handle(f.Fd()))
	os.Stderr, os.Stdout = f, f
	if s.o.LogMaxSize == 0 {
		s.o.LogMaxSize = 50 << 20
	}
	return os.Setenv("OPENREX_SERVER_LOG", path)
}
