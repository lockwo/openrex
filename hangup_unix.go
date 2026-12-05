//go:build !windows

package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/lockwo/openrex/internal/serverlog"
	"golang.org/x/sys/unix"
)

// watchHangup handles SIGHUP as Rex does. A server that openrex server
// start launched reopens its log; a server in a terminal saves and stops,
// since closing the terminal sends the signal; any other server logs the
// signal and keeps running. A server started under nohup never sees it.
func watchHangup(ctx context.Context, log *slog.Logger, logPath string, limited *serverlog.Limited, stop func()) {
	if signal.Ignored(syscall.SIGHUP) {
		return
	}
	terminal := false
	if tty, err := os.Open("/dev/tty"); err == nil {
		tty.Close()
		terminal = true
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		defer signal.Stop(hup)
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
			}
			switch {
			case logPath != "":
				if err := reopenLog(logPath); err != nil {
					log.Error("reopening the log file after SIGHUP", "path", logPath, "err", err)
					continue
				}
				if limited != nil {
					limited.Resync()
				}
				log.Info("reopened the log file after SIGHUP", "path", logPath)
			case terminal:
				log.Info("stopping after SIGHUP, because the server's terminal hung up")
				stop()
				return
			default:
				log.Warn("ignoring SIGHUP", "reason", "this server has no terminal to hang up and no log file to reopen", "hint", "send SIGTERM to stop it")
			}
		}
	}()
}

// reopenLog points standard output and error at the log file, which a log
// rotation tool may have replaced.
func reopenLog(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := unix.Dup2(int(f.Fd()), 1); err != nil {
		return err
	}
	return unix.Dup2(int(f.Fd()), 2)
}
