package hostid

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
)

// ErrServerLockHeld means another server holds the server lock.
var ErrServerLockHeld = errors.New("state directory already in use by another server")

// HoldServerLock takes the ServerLock beside the session directory
// sessions and, as Rex does, records in it who holds it: this host, this
// process and its build, and since when. release clears the record and
// lets the lock go. A server that is killed leaves its record behind.
func HoldServerLock(sessions, build string) (release func(), err error) {
	dir := filepath.Dir(sessions)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, ServerLock)
	l := flock.New(path, flock.SetPermissions(0o600))
	ok, err := l.TryLock()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrServerLockHeld
	}
	host, _ := os.Hostname()
	// The record only informs, so a lock that cannot hold one, as Windows
	// keeps a locked file from other handles' writes, is held without it.
	if record, err := json.Marshal(struct {
		V     int    `json:"v"`
		Host  string `json:"host"`
		PID   int    `json:"pid"`
		Since string `json:"since"`
		Build string `json:"build"`
	}{1, host, os.Getpid(), time.Now().UTC().Format(time.RFC3339Nano), build}); err == nil {
		_ = os.WriteFile(path, append([]byte("\n"), record...), 0o600)
	}
	return func() {
		_ = os.Truncate(path, 0)
		_ = l.Unlock()
	}, nil
}
