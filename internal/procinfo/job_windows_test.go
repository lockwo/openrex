package procinfo

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

const jobHelperEnv = "OPENREX_JOB_HELPER"

// TestJobHelperProcess is not a test: the tests below run this binary as
// the processes of a terminal job.
func TestJobHelperProcess(t *testing.T) {
	switch os.Getenv(jobHelperEnv) {
	case "":
		t.Skip("helper process for the job tests")
	case "spawn":
		// Start a child outside the job, as a Cygwin program does.
		self, err := os.Executable()
		if err == nil {
			child := exec.Command(self, "-test.run=^TestJobHelperProcess$")
			child.Env = append(os.Environ(), jobHelperEnv+"=sleep")
			child.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_BREAKAWAY_FROM_JOB}
			if err = child.Start(); err == nil {
				fmt.Println(child.Process.Pid)
			}
		}
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			fmt.Println("denied")
		} else if err != nil {
			fmt.Println("error:", err)
		}
	}
	time.Sleep(time.Minute)
	os.Exit(0)
}

var ntResumeProcess = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtResumeProcess")

// startInJob starts exe as a helper in j before it can run anything, and
// returns its standard output.
func startInJob(t *testing.T, j *ProcessJob, exe, mode string) (*exec.Cmd, io.Reader) {
	t.Helper()
	cmd := exec.Command(exe, "-test.run=^TestJobHelperProcess$")
	cmd.Env = append(os.Environ(), jobHelperEnv+"="+mode)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_SUSPENDED}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.PROCESS_SUSPEND_RESUME, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if err := j.Attach(h, cmd.Process.Pid); err != nil {
		t.Fatal(err)
	}
	if status, _, _ := ntResumeProcess.Call(uintptr(h)); int32(status) < 0 {
		t.Fatal(windows.NTStatus(status))
	}
	return cmd, out
}

func newJob(t *testing.T) *ProcessJob {
	t.Helper()
	j, err := NewProcessJob()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(j.Close)
	return j
}

func TestBreakawayChildFollowsJob(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	for _, msys := range []bool{false, true} {
		t.Run(fmt.Sprintf("msys=%v", msys), func(t *testing.T) {
			// The helper runs from its own directory, which for MSYS2
			// holds the runtime DLL Rex looks for beside a program.
			dir := t.TempDir()
			exe := filepath.Join(dir, "helper.exe")
			if err := os.WriteFile(exe, image, 0o700); err != nil {
				t.Fatal(err)
			}
			if msys {
				if err := os.WriteFile(filepath.Join(dir, "msys-2.0.dll"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			j := newJob(t)
			spawner, out := startInJob(t, j, exe, "spawn")
			lines := make(chan string, 1)
			go func() {
				line, _ := bufio.NewReader(out).ReadString('\n')
				lines <- strings.TrimSpace(line)
			}()
			var line string
			select {
			case line = <-lines:
			case <-time.After(30 * time.Second):
				t.Fatal("the helper did not start its child")
			}
			if line == "denied" {
				t.Skip("the test's own job does not let a child leave it")
			}
			child, err := strconv.Atoi(line)
			if err != nil {
				t.Fatalf("helper: %s", line)
			}
			h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, uint32(child))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				windows.TerminateProcess(h, 1)
				windows.WaitForSingleObject(h, windows.INFINITE)
				windows.CloseHandle(h)
			})
			if TerminalJob(h) != 0 {
				t.Fatal("the child started with CREATE_BREAKAWAY_FROM_JOB is still in the job")
			}
			listed := slices.ContainsFunc(j.processes(), func(p processEntry) bool { return p.pid == child })
			owner := TerminalAncestor(child)
			if msys {
				if !listed || owner != spawner.Process.Pid {
					t.Fatalf("MSYS2 child: listed %v, terminal %d, want listed in terminal %d", listed, owner, spawner.Process.Pid)
				}
			} else if listed || owner != 0 {
				t.Fatalf("child that left the job: listed %v, terminal %d, want neither", listed, owner)
			}
		})
	}
}

func TestJobNotifiesProcesses(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	j := newJob(t)
	calls := make(chan struct{}, 1)
	stop := j.Watch(func() {
		select {
		case calls <- struct{}{}:
		default:
		}
	})
	defer stop()
	// Rex hints from the messages with no fixed bound: wait until the
	// watch reports what the job's messages say.
	await := func(what string, done func() bool) {
		t.Helper()
		deadline := time.After(10 * time.Second)
		for !done() {
			select {
			case <-calls:
			case <-deadline:
				t.Fatalf("no notification that %s", what)
			}
		}
	}
	cmd, _ := startInJob(t, j, self, "sleep")
	pid := cmd.Process.Pid
	await("the process started", func() bool { return lookupJob(pid) == j })
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	cmd.Wait()
	await("the process exited", func() bool { return lookupJob(pid) == nil })
}

func TestClosingJobEndsProcesses(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	j := newJob(t)
	cmd, _ := startInJob(t, j, self, "sleep")
	exited := make(chan struct{})
	go func() { cmd.Wait(); close(exited) }()
	j.Close()
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		t.Fatal("closing the job left its process running")
	}
}
