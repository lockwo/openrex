package server

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"unicode/utf16"
	"unsafe"

	"github.com/lockwo/openrex/internal/procinfo"
	"golang.org/x/sys/windows"
)

// Assign the suspended child before it can create processes outside our
// view. As in Rex, allow launching without a job when nesting is forbidden.
func startPTY(dev terminalDevice, name string, args []string, cwd string, env []string) (_ *os.Process, err error) {
	name, err = exec.LookPath(name) // resolve Windows executable extensions
	if err != nil {
		return nil, err
	}
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	line, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(args))
	if err != nil {
		return nil, err
	}
	var dir *uint16
	if cwd != "" {
		dir, err = windows.UTF16PtrFromString(cwd)
		if err != nil {
			return nil, err
		}
	}
	// Environ handles Windows's case-insensitive keys and required SYSTEMROOT.
	var block []uint16
	for _, entry := range (&exec.Cmd{Env: env}).Environ() {
		for _, r := range entry {
			block = utf16.AppendRune(block, r)
		}
		block = append(block, 0)
	}
	block = append(block, 0)

	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return nil, err
	}
	defer attrs.Delete()
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, dev.console, unsafe.Sizeof(dev.console)); err != nil {
		return nil, err
	}
	var si windows.StartupInfoEx
	si.Cb, si.ProcThreadAttributeList = uint32(unsafe.Sizeof(si)), attrs.List()
	// A ConPTY child must use its console for standard I/O. Without this
	// flag Windows can copy the parent's redirected handles, even with
	// handle inheritance disabled. Null standard handles select ConPTY.
	si.Flags = windows.STARTF_USESTDHANDLES
	job, err := procinfo.NewProcessJob()
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil && job != nil {
			job.Close()
		}
	}()

	var pi windows.ProcessInformation
	const flags = windows.CREATE_UNICODE_ENVIRONMENT | windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_SUSPENDED
	if err := windows.CreateProcess(path, line, nil, nil, false, flags, &block[0], dir, &si.StartupInfo, &pi); err != nil {
		return nil, fmt.Errorf("failed to create process: %w", err)
	}
	defer windows.CloseHandle(pi.Thread)
	defer func() {
		if err != nil {
			_ = windows.TerminateProcess(pi.Process, 1)
			_ = windows.CloseHandle(pi.Process)
		}
	}()
	if err := job.Attach(pi.Process, int(pi.ProcessId)); err != nil {
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return nil, fmt.Errorf("tracking terminal processes: %w", err)
		}
		job.Close()
		job = nil
	}

	child, err := os.FindProcess(int(pi.ProcessId))
	if err != nil {
		return nil, err
	}
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		_ = child.Release()
		return nil, fmt.Errorf("resuming terminal process: %w", err)
	}
	// Wait uses the os.Process handle. Retain the original handle with its
	// termination rights until reap, including when no job could be attached.
	dev.child, dev.job = pi.Process, job
	return child, nil
}
