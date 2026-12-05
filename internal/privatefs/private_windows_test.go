package privatefs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsPrivateStateAndKey(t *testing.T) {
	base, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	b := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(base.Fd()), &b[0], uint32(len(b)), 0)
	if err != nil || n >= uint32(len(b)) {
		t.Fatalf("final temp directory: length %d, error %v", n, err)
	}
	dir := filepath.Join(strings.TrimPrefix(windows.UTF16ToString(b[:n]), `\\?\`), "state")
	if err := EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDir(dir); err != nil {
		t.Fatalf("reopen private state: %v", err)
	}
	p := filepath.Join(dir, "key")
	if err := os.WriteFile(p, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	// Elevated CI runners may default the file owner to Administrators.
	if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, u.User.Sid, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	f, err := OpenFile(p)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	for _, target := range []string{p, dir} {
		sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + u.User.Sid.String() + ")(A;;FR;;;WD)")
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(target, windows.SE_FILE_OBJECT, windows.PROTECTED_DACL_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
	}
	if f, err := OpenFile(p); err == nil {
		f.Close()
		t.Fatal("accepted explicitly world-readable key")
	}
	if err := EnsureDir(dir); err == nil {
		t.Fatal("accepted explicitly world-readable state or repaired its DACL")
	}
}
