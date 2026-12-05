package server

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/gofrs/flock"
	"github.com/lockwo/openrex/internal/transfer"
)

// Like Rex's, a server keeps directories of its own below the state
// directory, each KIND/PID-TOKEN with a lock in KIND/.locks that it holds
// while it runs: terminal for what terminals keep, uploads for the files
// users drop on terminals, and fs-staging for the journal of the stages
// that copies onto this machine fill. A server claims each when it first
// needs it and then removes what servers that no longer run left there.
// As Rex does, it removes their staged copies already as it starts.

const (
	terminalKind = "terminal"
	uploadsKind  = "uploads"
	stagingKind  = "fs-staging"
)

var stateDirs = struct {
	sync.Mutex
	root  string
	locks map[string]*flock.Flock // kind -> this server's lock
}{locks: map[string]*flock.Flock{}}

// processName names this server's directories: its process ID and a
// random token.
var processName = sync.OnceValue(func() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%d-%s", os.Getpid(), hex.EncodeToString(b[:]))
})

// UseStateDirs keeps this server's directories below state, and removes
// the staged copies of servers that no longer run. Call it before the
// first terminal starts.
func UseStateDirs(state string) {
	stateDirs.Lock()
	stateDirs.root = state
	stateDirs.Unlock()
	sweepStateDir(filepath.Join(state, stagingKind), true)
}

// processDir claims this server's directory of kind and names it, or ""
// when the server keeps no state directory.
func processDir(kind string) string {
	stateDirs.Lock()
	defer stateDirs.Unlock()
	if stateDirs.root == "" {
		return ""
	}
	root := filepath.Join(stateDirs.root, kind)
	if _, held := stateDirs.locks[kind]; !held {
		locks := filepath.Join(root, ".locks")
		if err := os.MkdirAll(locks, 0o700); err == nil {
			l := flock.New(filepath.Join(locks, processName()))
			if ok, err := l.TryLock(); err == nil && ok {
				stateDirs.locks[kind] = l
				if kind != stagingKind {
					sweepStateDir(root, false)
				}
			}
		}
	}
	return filepath.Join(root, processName())
}

// claimTerminalDirs claims what a terminal keeps on disk as one starts.
func claimTerminalDirs() {
	processDir(terminalKind)
	processDir(uploadsKind)
}

// sweepStateDir removes the directories and locks below root that no
// running server holds. A staging journal's stages go with it.
func sweepStateDir(root string, journal bool) {
	locks := filepath.Join(root, ".locks")
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	own := processName()
	for _, e := range entries {
		if e.Name() == ".locks" || e.Name() == own {
			continue
		}
		l := flock.New(filepath.Join(locks, e.Name()))
		if ok, err := l.TryLock(); err != nil || !ok {
			continue
		}
		dir := filepath.Join(root, e.Name())
		if journal {
			removeJournaledStages(dir)
		}
		_ = os.RemoveAll(dir)
		_ = os.Remove(l.Path())
		_ = l.Unlock()
	}
	// Locks whose directory is gone are left by servers that stopped.
	stale, _ := os.ReadDir(locks)
	for _, e := range stale {
		if e.Name() == own {
			continue
		}
		if _, err := os.Lstat(filepath.Join(root, e.Name())); err == nil {
			continue
		}
		l := flock.New(filepath.Join(locks, e.Name()))
		if ok, err := l.TryLock(); err == nil && ok {
			_ = os.Remove(l.Path())
			_ = l.Unlock()
		}
	}
}

// isStage reports a stage's path.
func isStage(path string) bool {
	base := filepath.Base(path)
	return filepath.IsAbs(path) && strings.HasPrefix(base, transfer.StagePrefix) && len(base) > len(transfer.StagePrefix)
}

// journalStage records a stage in this server's staging journal, so that
// a server that starts after this one was killed removes it. The returned
// function forgets it.
func journalStage(stage string) func() {
	dir := processDir(stagingKind)
	if dir == "" || os.MkdirAll(dir, 0o700) != nil {
		return func() {}
	}
	entry := filepath.Join(dir, filepath.Base(stage))
	if os.WriteFile(entry, []byte(stage), 0o600) != nil {
		return func() {}
	}
	return func() { _ = os.Remove(entry) }
}

func removeJournaledStages(dir string) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err == nil && isStage(string(b)) {
			_ = os.RemoveAll(string(b))
		}
	}
}
