package hostid

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/gofrs/flock"
	"github.com/lockwo/openrex/internal/machineid"
)

// OwnerFile names the machine that owns a state directory, as on Rex. The
// first machine to use the directory claims it, and another machine that
// shares it, through an NFS home say, keeps its state in machines/OWNER
// below it, so that each machine is a host of its own.
const OwnerFile = "machine-owner"

var stateRoots sync.Map // root -> resolved directory

// StateRoot is the state directory this machine uses for root, made
// absolute: root itself once this machine owns it, or its machines/OWNER
// directory when another machine does. A machine with no owner token uses
// root as it is.
func StateRoot(root string) (string, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	owner := machineid.Owner()
	if owner == "" {
		return root, nil
	}
	if dir, ok := stateRoots.Load(root); ok {
		return dir.(string), nil
	}
	dir, err := chooseStateRoot(root, owner)
	if err != nil {
		return "", fmt.Errorf("resolving state directory %q: %w", root, err)
	}
	stateRoots.Store(root, dir)
	return dir, nil
}

func chooseStateRoot(root, owner string) (string, error) {
	own := filepath.Join(root, "machines", owner)
	got, err := readOwner(root)
	if errors.Is(err, fs.ErrNotExist) {
		// A server on another machine already runs from the unclaimed
		// directory, one from before owners were recorded say: leave
		// the directory to it, as Rex does.
		if lockHeldElsewhere(root) {
			return own, nil
		}
		got, err = claimStateRoot(root, owner)
	}
	if err != nil {
		return "", err
	}
	if got == owner {
		return root, nil
	}
	return own, nil
}

// ServerLock is the lock a server that saves its sessions holds while it
// runs, next to its SessionDir, as Rex's servers hold it.
const ServerLock = "snapshot.lock"

// ServerDir is the directory below state of the server listening on
// endpointURL: servers/ and the SHA-256 of the URL, as on Rex, so that
// servers on different endpoints can share a state directory.
func ServerDir(state, endpointURL string) string {
	sum := sha256.Sum256([]byte(endpointURL))
	return filepath.Join(state, "servers", hex.EncodeToString(sum[:]))
}

// SessionDir is where the server listening on endpointURL saves its
// sessions below state. It holds the ServerLock beside it.
func SessionDir(state, endpointURL string) string {
	return filepath.Join(ServerDir(state, endpointURL), "snapshot")
}

// lockHeldElsewhere reports whether a server on another machine holds one
// of root's server locks.
func lockHeldElsewhere(root string) bool {
	servers := filepath.Join(root, "servers")
	entries, _ := os.ReadDir(servers)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		path := filepath.Join(servers, e.Name(), ServerLock)
		if lockHeld(path) && !lockHeldHere(path, e.Name()) {
			return true
		}
	}
	return false
}

// lockHeld reports whether a process holds the lock file at path, which
// it does not create.
func lockHeld(path string) bool {
	if _, err := os.Lstat(path); err != nil {
		return false
	}
	l := flock.New(path)
	ok, err := l.TryLock()
	if err != nil {
		return false
	}
	if ok {
		_ = l.Unlock()
		return false
	}
	return true
}

func readOwner(root string) (string, error) {
	b, err := os.ReadFile(filepath.Join(root, OwnerFile))
	if err != nil {
		return "", err
	}
	owner := string(bytes.TrimSpace(b))
	if owner == "" {
		return "", fmt.Errorf("owner file in %s is empty", root)
	}
	return owner, nil
}

// claimStateRoot publishes owner as the root's owner unless another
// machine got there first, and returns whichever owns it.
func claimStateRoot(root, owner string) (string, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(root, OwnerFile+"-*.tmp")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(owner + "\n")
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	if err := os.Link(tmp.Name(), filepath.Join(root, OwnerFile)); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", err
	}
	return readOwner(root)
}
