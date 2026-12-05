//go:build linux

package loginserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/lockwo/openrex/internal/pam"
)

// SessionOptions are the flags of "login-server session", the helper that
// the login server runs as root to start one account's server inside a
// login session.
type SessionOptions struct {
	Account     string
	Principal   string // the caller's display name, for the session's records
	RemoteAddr  string // the caller's IP address
	RuntimeRoot string
	PAM         bool
	PAMService  string
	Args        []string // the server's arguments, after "--"
	Log         *slog.Logger
}

// sessionTTY names the sessions the helper opens, in PAM and logind.
const sessionTTY = "rex"

// RunSession opens the login session, runs the account's server in it until
// the server exits, and closes the session. It returns the server's exit
// status.
func RunSession(o SessionOptions) (int, error) {
	acct, err := lookupAccount(o.Account)
	if err != nil {
		return 1, fmt.Errorf("looking up account %q: %w", o.Account, err)
	}
	u, err := user.Lookup(o.Account)
	if err != nil {
		return 1, fmt.Errorf("looking up account %q: %w", o.Account, err)
	}
	shell := loginShell(o.Account)
	var pamEnv []string
	if o.PAM {
		h, err := pam.Start(o.PAMService, o.Account)
		if err != nil {
			return 1, err
		}
		defer func() {
			if err := h.End(); err != nil {
				o.Log.Warn("ending PAM transaction", "account", o.Account, "error", err)
			}
		}()
		_ = h.SetItem(pam.TTY, sessionTTY)
		if o.RemoteAddr != "" {
			_ = h.SetItem(pam.RHost, o.RemoteAddr)
		}
		if o.Principal != "" {
			_ = h.SetItem(pam.RUser, o.Principal)
		}
		err = h.AccountManagement()
		logPAMMessages(o.Log, o.Account, h)
		if err != nil {
			var pe *pam.Error
			if errors.As(err, &pe) {
				return 1, &UnavailableError{Account: o.Account, Reason: pe.Text}
			}
			return 1, err
		}
		if err := h.SetCredentials(); err != nil {
			o.Log.Warn("PAM credentials not established", "account", o.Account, "error", err)
		} else {
			defer func() {
				if err := h.DeleteCredentials(); err != nil {
					o.Log.Warn("deleting PAM credentials", "account", o.Account, "error", err)
				}
			}()
		}
		if err := h.OpenSession(); err != nil {
			logPAMMessages(o.Log, o.Account, h)
			return 1, fmt.Errorf("opening PAM session: %w", err)
		}
		defer func() {
			if err := h.CloseSession(); err != nil {
				o.Log.Warn("closing PAM session", "account", o.Account, "error", err)
			}
		}()
		logPAMMessages(o.Log, o.Account, h)
		pamEnv = h.Environment()
	} else if err := checkShadow(o.Account, shell); err != nil {
		return 1, err
	}

	env := []string{"HOME=" + acct.Home, "USER=" + o.Account, "LOGNAME=" + o.Account, "SHELL=" + shell}
	if p, ok := os.LookupEnv("PATH"); ok {
		env = append(env, "PATH="+p)
	}
	env = append(env, pamEnv...)
	runtimeRoot := sessionRuntimeRoot(pamEnv, o.RuntimeRoot, o.Account)
	if envValue(pamEnv, "XDG_RUNTIME_DIR") == "" {
		if err := prepareAccountDir(o.RuntimeRoot, acct); err != nil {
			return 1, err
		}
		env = append(env, "REX_RUNTIME_DIR="+runtimeRoot)
	}
	exe, err := os.Executable()
	if err != nil {
		return 1, err
	}
	groups, err := supplementaryGroups(u)
	if err != nil {
		return 1, err
	}
	cmd := exec.Command(exe, o.Args...)
	cmd.Dir = acct.Home
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	// The ready descriptor becomes descriptor 3 of the server.
	if ready := takeReadyFile(); ready != nil {
		cmd.ExtraFiles = []*os.File{ready}
		env = append(env, "REX_SERVER_READY_FD=3")
		defer ready.Close()
	}
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(acct.UID), Gid: uint32(acct.GID), Groups: groups},
		Setsid:     true,
	}
	if err := cmd.Start(); err != nil {
		return 1, fmt.Errorf("starting account server: %w", err)
	}
	for _, f := range cmd.ExtraFiles {
		f.Close()
	}
	rec := recordLogin(o, os.Getpid())
	attrs := []any{"account", o.Account, "principal", o.Principal, "pid", cmd.Process.Pid, "runtime_root", runtimeRoot}
	if o.RemoteAddr != "" {
		attrs = append(attrs, "remote_addr", o.RemoteAddr)
	}
	o.Log.Info("account server started", attrs...)
	status := 0
	if err := cmd.Wait(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return 1, err
		}
		status = exit.ExitCode()
	}
	rec.logout()
	level := slog.LevelInfo
	if status != 0 {
		level = slog.LevelWarn
	}
	o.Log.Log(context.Background(), level, "account server exited", "account", o.Account, "pid", cmd.Process.Pid, "status", status)
	return status, nil
}

// sessionRuntimeRoot is where the account's server keeps its socket: the
// runtime directory its login session made, or else one below the login
// server's runtime root.
func sessionRuntimeRoot(pamEnv []string, root, account string) string {
	if dir := envValue(pamEnv, "XDG_RUNTIME_DIR"); dir != "" {
		return filepath.Join(dir, "rex")
	}
	return filepath.Join(root, "accounts", account)
}

func envValue(env []string, key string) string {
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == key {
			return v
		}
	}
	return ""
}

func logPAMMessages(log *slog.Logger, account string, h *pam.Handle) {
	for _, m := range h.Messages() {
		log.Info("PAM message", "account", account, "message", m)
	}
}

// takeReadyFile is the ready descriptor that the login server passed, for
// the server to inherit.
func takeReadyFile() *os.File {
	fd, err := strconv.Atoi(os.Getenv("REX_SERVER_READY_FD"))
	if err != nil || fd < 3 {
		return nil
	}
	syscall.CloseOnExec(fd)
	return os.NewFile(uintptr(fd), "ready")
}

func supplementaryGroups(u *user.User) ([]uint32, error) {
	ids, err := u.GroupIds()
	if err != nil {
		return nil, fmt.Errorf("looking up the groups of %s: %w", u.Username, err)
	}
	out := make([]uint32, 0, len(ids))
	for _, id := range ids {
		if n, err := strconv.ParseUint(id, 10, 32); err == nil {
			out = append(out, uint32(n))
		}
	}
	return out, nil
}

// prepareAccountDir makes RUNTIME-ROOT/accounts/ACCOUNT, the runtime
// directory of an account whose login session sets no XDG_RUNTIME_DIR. As
// on Rex, anything else at that path, a symbolic link among them, is
// refused; the owner and mode are set on the directory itself, never
// through a link.
func prepareAccountDir(root string, a Account) error {
	parent := filepath.Join(root, "accounts")
	dir := filepath.Join(parent, a.Name)
	if fi, err := os.Lstat(dir); err == nil && !fi.IsDir() {
		return fmt.Errorf("account path %s is not a directory", dir)
	}
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return fmt.Errorf("creating account runtime directory: %w", err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("creating account runtime directory: %w", err)
	}
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("creating account runtime directory: %w", &os.PathError{Op: "open", Path: dir, Err: err})
	}
	defer syscall.Close(fd)
	if err := syscall.Fchown(fd, a.UID, a.GID); err != nil {
		return fmt.Errorf("creating account runtime directory: %w", &os.PathError{Op: "chown", Path: dir, Err: err})
	}
	if err := syscall.Fchmod(fd, 0o700); err != nil {
		return &os.PathError{Op: "chmod", Path: dir, Err: err}
	}
	return nil
}
