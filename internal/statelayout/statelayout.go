// Package statelayout knows the sessions OpenRex 1.0.1 saved at the top
// of a state directory, before each server kept its own below servers/,
// so that the server that adopts them and server stop --discard, which
// deletes them, agree on what they are.
package statelayout

import (
	"os"
	"path/filepath"
	"regexp"

	"github.com/gofrs/flock"
)

// Layout is the file a server saves its sessions in.
const Layout = "layout.json"

// legacyLock is the lock a 1.0.1 server held at the top of the state
// directory while it ran.
const legacyLock = "server.lock"

// legacyResume names the resume records of a 1.0.1 server's programs,
// kept beside its layout.
var legacyResume = regexp.MustCompile(`^resume-[0-9a-f]{64}\.json$`)

// EachLegacy calls each with the name of every file of the sessions a
// 1.0.1 server saved at the top of state, the layout last, so that work
// that stops part way finds the rest next time, and then removes that
// server's lock file. It reports whether there were such sessions. It
// leaves alone sessions that a 1.0.1 server still running holds.
func EachLegacy(state string, each func(name string) error) (bool, error) {
	if _, err := os.Lstat(filepath.Join(state, Layout)); err != nil {
		return false, nil
	}
	lock := filepath.Join(state, legacyLock)
	l := flock.New(lock)
	if _, err := os.Lstat(lock); err == nil {
		if ok, err := l.TryLock(); err != nil || !ok {
			return false, nil
		}
		defer l.Unlock()
	}
	entries, err := os.ReadDir(state)
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		if legacyResume.MatchString(e.Name()) {
			if err := each(e.Name()); err != nil {
				return true, err
			}
		}
	}
	if err := each(Layout); err != nil {
		return true, err
	}
	// Windows refuses to delete a file that is open, so the lock goes only
	// after it is released.
	_ = l.Unlock()
	_ = os.Remove(lock)
	return true, nil
}
