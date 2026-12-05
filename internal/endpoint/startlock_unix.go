//go:build !windows

package endpoint

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// LockStart takes the start.lock at path, an flock as Rex's is, and waits
// for whoever holds it, checking every 50ms, until ctx ends.
func LockStart(ctx context.Context, path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err = lockFile(ctx, f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func lockFile(ctx context.Context, f *os.File) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// HoldStartLock takes the start.lock beside the runtime record at
// recordPath for the server's startup, as Rex's server does. A client that
// started the server and holds the lock hands it over as
// REX_SERVER_START_LOCK_FD, with REX_SERVER_START_LOCK_HELD=1, and the
// server takes it as it is. Otherwise the server waits for whoever holds
// it, until ctx ends. ReleaseStartLock gives it up once the server is
// ready.
func HoldStartLock(ctx context.Context, recordPath string) error {
	fd, inherited := os.LookupEnv(StartLockFDEnv)
	held := os.Getenv(StartLockHeldEnv) == "1"
	os.Unsetenv(StartLockFDEnv)
	os.Unsetenv(StartLockHeldEnv)
	if inherited {
		n, err := strconv.Atoi(fd)
		if err != nil || n < 3 {
			return errors.New(StartLockFDEnv + " is not a descriptor")
		}
		f := os.NewFile(uintptr(n), "start.lock")
		if !held {
			if err := lockFile(ctx, f); err != nil {
				f.Close()
				return err
			}
		}
		startLock = f
		return nil
	}
	dir := filepath.Dir(recordPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := LockStart(ctx, filepath.Join(dir, "start.lock"))
	if err != nil {
		return err
	}
	startLock = f
	return nil
}

// ReleaseStartLock gives up the start lock HoldStartLock took.
func ReleaseStartLock() {
	if startLock != nil {
		startLock.Close()
		startLock = nil
	}
}

// startLock is the start lock the server holds while it starts.
var startLock *os.File
