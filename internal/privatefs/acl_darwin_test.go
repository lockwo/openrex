package privatefs

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestDarwinACLOverridesPrivateMode(t *testing.T) {
	p := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(p, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	// chmod changes the ACL on this temporary fixture only. Darwin does
	// not reflect extended allow ACEs in the POSIX group/other mode bits.
	if b, err := exec.Command("/bin/chmod", "+a", "everyone allow read", p).CombinedOutput(); err != nil {
		t.Fatalf("set test ACL: %s: %v", b, err)
	}
	if f, err := OpenFile(p); err == nil {
		f.Close()
		t.Fatal("accepted effective read grant outside the file's mode bits")
	}
}
