package resume

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lockwo/openrex/internal/privatefs"
	"golang.org/x/sys/windows"
)

// CI may put TEMP under an 8.3 alias. Use the long name on disk rather
// than weakening the production rule that rejects aliases.
func windowsTestPath(t *testing.T, path string) (string, os.FileInfo) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	buf := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(f.Fd()), &buf[0], uint32(len(buf)), 0)
	if err != nil || n >= uint32(len(buf)) {
		t.Fatalf("final path for %q: length %d, error %v", path, n, err)
	}
	p := strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`)
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return p, fi
}

func windowsTestACL(t *testing.T, path string, user *windows.SID, extra string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + user.String() + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" + extra)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.PROTECTED_DACL_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION, user, nil, dacl, nil)
	if err != nil {
		t.Fatal(err)
	}
}

func TestWindowsInheritedPolicyACL(t *testing.T) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	dir, _ := windowsTestPath(t, t.TempDir())
	windowsTestACL(t, dir, u.User.Sid, "")
	// Match Store.save: the tempfile is still open for writing, and its
	// DACL is inherited rather than supplied by an icacls invocation.
	f, err := os.CreateTemp(dir, "resume-")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// Elevated CI runners can default the owner of a new file to BUILTIN
	// Administrators. Set its owner, without changing its inherited DACL.
	if windows.GetCurrentProcessToken().IsElevated() {
		err = windows.SetNamedSecurityInfo(f.Name(), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, u.User.Sid, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(path string, fi os.FileInfo, private, ancestor, want bool) {
		t.Helper()
		proof := privatefs.OpenVerified(path, fi, 0)
		if proof == nil {
			t.Fatalf("cannot open canonical NTFS node %s", path)
		}
		defer proof.Close()
		got := privatefs.SafeDACL(windows.Handle(proof.Fd()), u.User.Sid, private, fi.IsDir(), ancestor)
		if got != want {
			t.Fatalf("ACL on %s (private=%v ancestor=%v): got %v, want %v", path, private, ancestor, got, want)
		}
	}
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	check(f.Name(), fi, true, false, true)
	if _, ordinary := userID(); ordinary && !safeNode(f.Name(), fi, true) {
		t.Fatal("ordinary user's protected inherited file was rejected")
	}
	windowsTestACL(t, f.Name(), u.User.Sid, "(A;;FR;;;WD)")
	check(f.Name(), fi, true, false, false)
	check(f.Name(), fi, false, false, true)
	windowsTestACL(t, f.Name(), u.User.Sid, "(A;;FW;;;WD)")
	check(f.Name(), fi, false, false, false)

	windowsTestACL(t, dir, u.User.Sid, "(A;;0x4;;;AU)") // create a subdirectory
	_, di := windowsTestPath(t, dir)
	check(dir, di, false, true, true)
	check(dir, di, false, false, false)
	windowsTestACL(t, dir, u.User.Sid, "(A;;0x40;;;AU)") // delete an existing child
	check(dir, di, false, true, false)
}

func TestWindowsChild(t *testing.T) {
	if os.Getenv("OPENREX_TEST_RESUME_BLOCK_ON_STDIN") == "1" {
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	p, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	p, _ = windowsTestPath(t, p)
	cmd := exec.Command(p, "-test.run=^TestWindowsChild$")
	cmd.Env = append(os.Environ(), "OPENREX_TEST_RESUME_BLOCK_ON_STDIN=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdin.Close()
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	})
	pid := cmd.Process.Pid
	uid, ordinary := userID()
	child, accepted := meta(pid)
	if windows.GetCurrentProcessToken().IsElevated() {
		if ordinary || accepted {
			t.Fatal("elevated parent/child accepted")
		}
		return
	}
	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !ordinary || uid != current.User.Sid.String() || !accepted || child.pid != pid || child.parent != os.Getpid() || child.start == 0 || child.sid != pid || child.tty == 0 {
		t.Fatalf("ordinary direct child proof failed: %#v, user %q, error %v", child, uid, err)
	}
	if _, accepted := meta(os.Getpid()); accepted {
		t.Fatal("daemon accepted itself as a PTY child")
	}
}

func TestWindowsRejectReparsePoint(t *testing.T) {
	dir, _ := windowsTestPath(t, t.TempDir())
	link := filepath.Join(dir, "alias")
	if err := os.Symlink(dir, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	fi, err := os.Stat(link) // Deliberately pass information about the target.
	if err != nil {
		t.Fatal(err)
	}
	if f := privatefs.OpenVerified(link, fi, 0); f != nil {
		f.Close()
		t.Fatal("reparse point accepted as a normal directory")
	}
}
