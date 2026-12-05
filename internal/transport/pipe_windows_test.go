package transport

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// A pipe this process creates is dialed.
func TestDialPipeAcceptsOwnPipe(t *testing.T) {
	path := fmt.Sprintf(`\\.\pipe\openrex-test-%d`, time.Now().UnixNano())
	l, err := winio.ListenPipe(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := dialPipe(ctx, path)
	if err != nil {
		t.Fatalf("own pipe: %v", err)
	}
	c.Close()
}

// The owner decision accepts this account, Administrators and LocalSystem,
// and refuses any other account.
func TestTrustedPipeOwner(t *testing.T) {
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	known := func(k windows.WELL_KNOWN_SID_TYPE) *windows.SID {
		s, err := windows.CreateWellKnownSid(k)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	other, err := windows.StringToSid("S-1-5-21-1111111111-2222222222-3333333333-1001")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		owner *windows.SID
		ok    bool
	}{
		{"this account", me.User.Sid, true},
		{"Administrators", known(windows.WinBuiltinAdministratorsSid), true},
		{"LocalSystem", known(windows.WinLocalSystemSid), true},
		{"another account", other, false},
		{"Users", known(windows.WinBuiltinUsersSid), false},
	} {
		if err := trustedOwner(`\\.\pipe\x`, c.owner, me.User.Sid); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
