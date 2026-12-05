//go:build !windows

package server

import (
	"fmt"
	"os"
	"time"

	pty "github.com/aymanbagabas/go-pty"
	"github.com/lockwo/openrex/internal/procinfo"
	"golang.org/x/sys/unix"
)

type terminalDevice = pty.UnixPty

func newPTY(cols, rows int) (terminalDevice, *os.File, *os.File, error) {
	p, err := pty.New()
	if err != nil {
		return nil, nil, nil, err
	}
	u := p.(terminalDevice)
	if err := u.Resize(cols, rows); err != nil {
		_ = u.Close()
		return nil, nil, nil, err
	}
	f, err := deviceFile(u)
	if err != nil {
		_ = u.Close()
		return nil, nil, nil, err
	}
	return u, f, f, nil
}

func deviceFile(u terminalDevice) (*os.File, error) {
	// creack/pty opens blocking descriptors on some BSDs. Use a pollable
	// duplicate so a descendant holding the slave cannot hang teardown.
	var fd int
	var dupErr error
	err := u.Control(func(master uintptr) { fd, dupErr = unix.FcntlInt(master, unix.F_DUPFD_CLOEXEC, 0) })
	if err != nil {
		return nil, err
	}
	if dupErr != nil {
		return nil, dupErr
	}
	if err = unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "openrex-pty")
	if err = f.SetDeadline(time.Time{}); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("PTY polling: %w", err)
	}
	return f, nil
}

func closeDevice(dev terminalDevice, reader *os.File) {
	_ = reader.Close()
	_ = dev.Close()
}

func killAttached(p terminalDevice, child *os.Process) {
	// A job-control shell may put the foreground program in a new group.
	_ = p.Control(func(fd uintptr) {
		if fg, err := unix.IoctlGetInt(int(fd), unix.TIOCGPGRP); err == nil && fg > 1 && fg != unix.Getpgrp() {
			_ = unix.Kill(-fg, unix.SIGKILL)
		}
	})
	_ = child.Kill()
}

func drainDevice(t *terminal, readDone <-chan struct{}, _ bool) {
	// Normally closing our inherited slave leaves read() at EOF/EIO after
	// the kernel queue is drained. Bound the wait for lingering descendants.
	_ = t.reader.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	<-readDone
	closeDevice(t.dev, t.reader)
}

// foregroundPID is the process group leader of the terminal's foreground
// job, or 0 when the terminal cannot say.
func foregroundPID(p terminalDevice) int {
	pid := 0
	_ = p.Control(func(fd uintptr) {
		if fg, err := unix.IoctlGetInt(int(fd), unix.TIOCGPGRP); err == nil && fg > 1 {
			pid = fg
		}
	})
	return pid
}

func foregroundCommand(p terminalDevice) int {
	return procinfo.Command(foregroundPID(p))
}

// watchJob has nothing to watch: only a Windows terminal's job reports its
// processes starting and exiting.
func watchJob(*terminal) (stop func()) { return func() {} }

// inputMode reads the terminal's line discipline: whether input echoes, is
// read a line at a time, and has keys such as Ctrl+C send signals.
func inputMode(p terminalDevice) (echo, canonical, signals bool, err error) {
	ctlErr := p.Control(func(fd uintptr) {
		var t *unix.Termios
		if t, err = unix.IoctlGetTermios(int(fd), getTermios); err == nil {
			echo, canonical, signals = t.Lflag&unix.ECHO != 0, t.Lflag&unix.ICANON != 0, t.Lflag&unix.ISIG != 0
		}
	})
	if err == nil {
		err = ctlErr
	}
	return
}
