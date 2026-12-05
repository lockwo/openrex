//go:build linux

package loginserver

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// startupTimeout bounds how long an account's server may take to say it is
// ready.
const startupTimeout = 30 * time.Second

// WrongPeerError refuses an account socket that another user serves.
type WrongPeerError struct {
	Path      string
	Account   string
	UID, Want int
}

func (e *WrongPeerError) Error() string {
	return fmt.Sprintf("refusing to connect to %s for account %q: it is served by uid %d, not by the account's uid %d", e.Path, e.Account, e.UID, e.Want)
}

// manager starts and reaches the servers of accounts.
type manager struct {
	runtimeRoot string
	pam         bool
	pamService  string
	log         *slog.Logger
	mu          sync.Mutex
	starting    map[string]*startCall
}

type startCall struct {
	done chan struct{}
	err  error
}

// socketDir is where the account's server keeps its sockets: the runtime
// directory that logind gives its login session, or the fallback below the
// login server's runtime root.
func (m *manager) socketDir(a Account) string {
	if m.pam && logind() {
		return filepath.Join("/run/user", strconv.Itoa(a.UID), "rex")
	}
	return filepath.Join(m.runtimeRoot, "accounts", a.Name)
}

func logind() bool {
	_, err := os.Stat("/run/systemd/system")
	return err == nil
}

// dial connects to the account server's login-server socket, refusing one
// that another user serves.
func (m *manager) dial(ctx context.Context, a Account) (net.Conn, error) {
	path := filepath.Join(m.socketDir(a), "login-server.sock")
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		c.Close()
		return nil, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) { cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil || credErr != nil {
		c.Close()
		return nil, errors.Join(err, credErr)
	}
	if int(cred.Uid) != a.UID {
		c.Close()
		return nil, &WrongPeerError{Path: path, Account: a.Name, UID: int(cred.Uid), Want: a.UID}
	}
	return c, nil
}

// ensure makes sure the account's server runs, starting it in a login
// session for caller if it does not.
func (m *manager) ensure(ctx context.Context, a Account, c Caller, remoteIP string) error {
	conn, err := m.dial(ctx, a)
	if err == nil {
		conn.Close()
		return nil
	}
	var wrong *WrongPeerError
	if errors.As(err, &wrong) {
		return fmt.Errorf("dialing account server %q: %w", a.Name, err)
	}
	m.mu.Lock()
	call := m.starting[a.Name]
	if call == nil {
		call = &startCall{done: make(chan struct{})}
		if m.starting == nil {
			m.starting = map[string]*startCall{}
		}
		m.starting[a.Name] = call
		go func() {
			call.err = m.start(a, c, remoteIP)
			if call.err != nil {
				m.log.Warn("account server startup failed", "account", a.Name, "error", call.err)
			}
			m.mu.Lock()
			delete(m.starting, a.Name)
			m.mu.Unlock()
			close(call.done)
		}()
	}
	m.mu.Unlock()
	select {
	case <-call.done:
		return call.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// start runs "login-server session" for the account and waits for its
// server's ready line.
func (m *manager) start(a Account, c Caller, remoteIP string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()
	args := []string{"login-server", "session", "--account", a.Name, "--principal", c.Display()}
	if remoteIP != "" {
		args = append(args, "--remote-addr", remoteIP)
	}
	args = append(args, "--runtime-root", m.runtimeRoot)
	if !m.pam {
		args = append(args, "--pam=false")
	}
	if m.pamService != defaultPAMService {
		args = append(args, "--pam-service", m.pamService)
	}
	args = append(args, "--", "server", "run", "--exit-empty")
	cmd := exec.Command(exe, args...)
	cmd.Env = append(os.Environ(), "REX_SERVER_READY_FD=3")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.ExtraFiles = []*os.File{w}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		w.Close()
		return err
	}
	w.Close()
	attrs := []any{"account", a.Name, "principal", c.Display(), "pid", cmd.Process.Pid}
	if remoteIP != "" {
		attrs = append(attrs, "remote_addr", remoteIP)
	}
	m.log.Info("launched account server", attrs...)
	exited := make(chan int, 1)
	go func() {
		status := 0
		if err := cmd.Wait(); err != nil {
			status = 1
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				status = exit.ExitCode()
			}
		}
		level := slog.LevelInfo
		if status != 0 {
			level = slog.LevelWarn
		}
		m.log.Log(context.Background(), level, "account server helper exited", "account", a.Name, "pid", cmd.Process.Pid, "status", status)
		exited <- status
	}()
	lines := make(chan []byte, 1)
	go func() {
		b, _ := bufio.NewReader(r).ReadBytes('\n')
		lines <- b
	}()
	var line []byte
	select {
	case line = <-lines:
	case <-time.After(startupTimeout):
		return fmt.Errorf("account server for %q startup timeout: %w", a.Name, context.DeadlineExceeded)
	}
	var ready struct {
		Endpoint string `json:"endpoint"`
	}
	if len(line) == 0 || json.Unmarshal(line, &ready) != nil {
		select {
		case status := <-exited:
			exited <- status
			return fmt.Errorf("account server for %q exited before readiness (status %d)", a.Name, status)
		case <-time.After(startupTimeout):
			return fmt.Errorf("account server for %q startup timeout: %w", a.Name, context.DeadlineExceeded)
		}
	}
	want := "unix://" + filepath.Join(m.socketDir(a), "server.sock")
	if ready.Endpoint != want {
		return fmt.Errorf("account server readiness endpoint %q does not match expected %q", ready.Endpoint, want)
	}
	ctx, cancel := context.WithTimeout(context.Background(), startupTimeout)
	defer cancel()
	conn, err := m.dial(ctx, a)
	if err != nil {
		return fmt.Errorf("dialing account server %q after start: %w", a.Name, err)
	}
	conn.Close()
	return nil
}
