//go:build windows

package server

import (
	"crypto/rand"
	"fmt"
	"os"
	"time"
	"unsafe"

	"github.com/lockwo/openrex/internal/procinfo"
	"golang.org/x/sys/windows"
)

type terminalDevice = *conPTY

type conPTY struct {
	// The opaque HPCON is passed as a pointer to UpdateProcThreadAttribute.
	// After startup, the terminal's retirement state serializes its use.
	console        unsafe.Pointer
	reader, writer *os.File
	child          windows.Handle
	job            *procinfo.ProcessJob
}

func newPTY(cols, rows int) (terminalDevice, *os.File, *os.File, error) {
	writer, in, err := consolePipe(false)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("creating ConPTY input: %w", err)
	}
	defer windows.CloseHandle(in)
	reader, out, err := consolePipe(true)
	if err != nil {
		_ = writer.Close()
		return nil, nil, nil, fmt.Errorf("creating ConPTY output: %w", err)
	}
	defer windows.CloseHandle(out)
	p := &conPTY{reader: reader, writer: writer}
	if err := windows.CreatePseudoConsole(windows.Coord{X: int16(cols), Y: int16(rows)}, in, out, 0, (*windows.Handle)(unsafe.Pointer(&p.console))); err != nil {
		_ = writer.Close()
		_ = reader.Close()
		return nil, nil, nil, fmt.Errorf("creating ConPTY: %w", err)
	}
	return p, reader, writer, nil
}

// ConPTY requires synchronous pipe ends. Give OpenRex the overlapped
// ends, so closing them cancels in-flight I/O instead of waiting on the
// same synchronous file object as an outstanding ReadFile or WriteFile.
func consolePipe(serverReads bool) (*os.File, windows.Handle, error) {
	name := `\\.\pipe\openrex-conpty-` + rand.Text()
	path, _ := windows.UTF16PtrFromString(name)
	mode, access := uint32(windows.PIPE_ACCESS_INBOUND), os.O_WRONLY
	if serverReads {
		mode, access = windows.PIPE_ACCESS_OUTBOUND, os.O_RDONLY
	}
	const buffer = 4096
	peer, err := windows.CreateNamedPipe(path, mode|windows.FILE_FLAG_FIRST_PIPE_INSTANCE, windows.PIPE_REJECT_REMOTE_CLIENTS, 1, buffer, buffer, 0, nil)
	if err != nil {
		return nil, 0, err
	}
	// OpenFile registers a new overlapped handle with Go's poller directly.
	// NewFile tries to query an existing handle's completion modes, which
	// can leave it unassociated and unable to set deadlines.
	f, err := os.OpenFile(name, access|windows.O_FILE_FLAG_OVERLAPPED, 0o600)
	if err != nil {
		_ = windows.CloseHandle(peer)
		return nil, 0, err
	}
	if err := f.SetDeadline(time.Time{}); err != nil {
		_ = f.Close()
		_ = windows.CloseHandle(peer)
		return nil, 0, err
	}
	return f, peer, nil
}

func (p *conPTY) Resize(cols, rows int) error {
	return windows.ResizePseudoConsole(windows.Handle(uintptr(p.console)), windows.Coord{X: int16(cols), Y: int16(rows)})
}

func (p *conPTY) closeConsole() {
	// ClosePseudoConsole can wait for client processes to exit on Windows
	// before 11 24H2. Like Rex, never wait for it in the terminal's close.
	go windows.ClosePseudoConsole(windows.Handle(uintptr(p.console)))
}

func closeDevice(p terminalDevice, _ *os.File) {
	_ = p.writer.Close()
	_ = p.reader.Close()
	p.closeConsole()
	if p.job != nil {
		p.job.Close()
	}
}

func killAttached(p terminalDevice, _ *os.Process) {
	// Close both pipes, then start console shutdown and close the job before
	// reap can wait for either. KILL_ON_JOB_CLOSE ends the remaining tree.
	closeDevice(p, p.reader)
	_ = windows.TerminateProcess(p.child, 1)
}

func drainDevice(t *terminal, readDone <-chan struct{}, killed bool) {
	p := t.dev
	if !killed {
		// On natural exit, keep reading the final ConPTY frame, but bound
		// the drain even if a descendant or ConPTY itself holds the pipe.
		_ = p.writer.Close()
		p.closeConsole()
		if p.job != nil {
			p.job.Close()
		}
		_ = p.reader.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	}
	<-readDone
	if !killed {
		_ = p.reader.Close()
	}
	_ = windows.CloseHandle(p.child)
}

func foregroundPID(p terminalDevice) int {
	if p.job != nil {
		return p.job.Foreground(false)
	}
	return 0
}

func foregroundCommand(p terminalDevice) int {
	if p.job != nil {
		return p.job.Foreground(true)
	}
	return 0
}

// watchJob hints the terminal's ports when its job reports a process
// starting or exiting, as Rex hints its port scan from the same messages.
func watchJob(t *terminal) (stop func()) {
	job := t.dev.job
	if job == nil {
		return func() {}
	}
	return job.Watch(t.hintPorts)
}

// inputMode is not available for a ConPTY: Rex answers not_found.
func inputMode(terminalDevice) (echo, canonical, signals bool, err error) {
	return false, false, false, &codedFault{404, "not_found", "input mode is not available on Windows"}
}
