package hostid

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/gofrs/flock"
	"github.com/lockwo/openrex/internal/machineid"
)

// The first machine claims a state directory; one that finds another
// machine's claim keeps its state below machines/.
func TestStateRoot(t *testing.T) {
	owner := machineid.Owner()
	if owner == "" {
		t.Skip("no machine ID here")
	}
	root := filepath.Join(t.TempDir(), "a")
	if dir, err := StateRoot(root); err != nil || dir != root {
		t.Fatalf("StateRoot = %q, %v", dir, err)
	}
	b, err := os.ReadFile(filepath.Join(root, OwnerFile))
	if err != nil || string(b) != owner+"\n" {
		t.Fatalf("owner file = %q, %v", b, err)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 1 {
		t.Fatalf("root holds %d entries, want the owner file only", len(entries))
	}
	other := t.TempDir()
	os.WriteFile(filepath.Join(other, OwnerFile), []byte("0123456789abcdef0123456789abcdef\n"), 0o600)
	if dir, err := StateRoot(other); err != nil || dir != filepath.Join(other, "machines", owner) {
		t.Fatalf("StateRoot of another machine's directory = %q, %v", dir, err)
	}
	empty := t.TempDir()
	os.WriteFile(filepath.Join(empty, OwnerFile), []byte("\n"), 0o600)
	if _, err := StateRoot(empty); err == nil {
		t.Fatal("an empty owner file was accepted")
	}
}

// A directory that no machine owns yet is claimed even while a server
// runs from it, when that server is this machine's.
func TestStateRootInUseHere(t *testing.T) {
	owner := machineid.Owner()
	if owner == "" {
		t.Skip("no machine ID here")
	}
	root := t.TempDir()
	dir := ServerDir(root, "unix:///tmp/x.sock")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	l := flock.New(filepath.Join(dir, ServerLock))
	if ok, err := l.TryLock(); err != nil || !ok {
		t.Fatal(ok, err)
	}
	defer l.Unlock()
	if !lockHeld(l.Path()) || lockHeldElsewhere(root) {
		t.Fatal("this process's lock is not held here")
	}
	if dir, err := StateRoot(root); err != nil || dir != root {
		t.Fatalf("StateRoot = %q, %v", dir, err)
	}
}

// A server's directory is named as Rex names it for the same endpoint.
func TestServerDir(t *testing.T) {
	const want = "627d7dee95ce64ce72726a1603e9b0104d8e3a93a48c0e48a795f3da55559b59"
	if got := ServerDir("state", "unix:///tmp/p/s1.sock"); got != filepath.Join("state", "servers", want) {
		t.Fatalf("ServerDir = %q", got)
	}
}
