package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/lockwo/openrex/internal/pairing"
)

func TestPairingMethods(t *testing.T) {
	ctx := context.Background()
	s := New()
	defer s.Close()
	if _, err := s.RexCall(ctx, "", "server.pairing.close", nil); err == nil || err.Error() != "this server cannot pair devices" || err.(*fault).code != 501 {
		t.Errorf("without pairing: %v", err)
	}
	if s.PairingStatus() != nil {
		t.Error("a server that can't pair reports no pairing status")
	}
	s.UsePairing(pairing.New(filepath.Join(t.TempDir(), "pairing"), nil, pairing.Options{UserAgent: "openrex/test"}))
	got, err := s.RexCall(ctx, "", "server.pairing.close", json.RawMessage(`{"ignored":1}`))
	if err != nil || rexJSON(t, got) != `{"pairing":{"state":"off"}}` {
		t.Errorf("close: %s %v", rexJSON(t, got), err)
	}
	for _, tt := range []struct{ method, args, want string }{
		{"server.pairing.confirm", `{}`, "device_id is required"},
		{"server.pairing.reject", `{"device_id":"nodekey:abc"}`, `device_id is not a device ID. A device ID is "nodekey:" followed by 64 hex digits, as the pairing status shows it`},
		{"server.pairing.remove", `{"device_id":5}`, `netapi: decoding args for "server.pairing.remove": json: cannot unmarshal number into Go struct field ServerPairingRemoveInput.device_id of type string`},
		{"server.pairing.confirm", `{"device_id":"nodekey:` + strings.Repeat("AB", 32) + `"}`, "no device with that ID is waiting to pair"},
		{"server.pairing.remove", `{"device_id":"nodekey:` + strings.Repeat("ab", 32) + `"}`, "no paired device has that ID"},
	} {
		if _, err := s.RexCall(ctx, "", tt.method, json.RawMessage(tt.args)); err == nil || err.Error() != tt.want {
			t.Errorf("%s %s: %v, want %q", tt.method, tt.args, err, tt.want)
		}
	}
	// Pairing is managed only from this machine.
	remote := context.WithValue(ctx, http.LocalAddrContextKey, &net.TCPAddr{IP: net.ParseIP("100.64.0.1"), Port: 443})
	for _, m := range []string{"server.pairing.open", "server.apple.privacy_status", "server.apple.grant_file_access"} {
		if _, err := s.RexCall(remote, "", m, nil); err == nil || err.(*fault).code != 403 {
			t.Errorf("remote %s: %v", m, err)
		}
	}
}

// As Rex keeps server.stop to its local socket, the HTTP API keeps it to
// the owner over loopback: not a token holder over the tailnet or a
// non-loopback TLS listener, nor (through OwnerLocal) a paired browser.
func TestHTTPStopOwnerOnly(t *testing.T) {
	s := New()
	defer s.Close()
	stopped := make(chan struct{})
	s.StopHook(func() { close(stopped) })
	remote := context.WithValue(context.Background(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.ParseIP("100.64.0.1"), Port: 443})
	if _, err := s.RexCall(remote, "", "server.stop", nil); err == nil || err.(*fault).code != 403 {
		t.Fatalf("remote server.stop: %v", err)
	}
	loopback := context.WithValue(context.Background(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 7731})
	if _, err := s.RexCall(loopback, "", "server.stop", nil); err != nil {
		t.Fatalf("owner's server.stop: %v", err)
	}
	<-stopped
}

func TestAppleMethods(t *testing.T) {
	ctx := context.Background()
	s := New()
	defer s.Close()
	dir := t.TempDir()
	file := filepath.Join(dir, "dropped.txt")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "gone")
	_, notFound := os.Open(missing) // the system's own words for a missing file
	got, err := s.RexCall(ctx, "", "server.apple.grant_file_access", json.RawMessage(fmt.Sprintf(`{"files":[{"path":%q},{"path":%q},{"path":"relative.txt"},{"path":%q},{"token":"x"}]}`, file, dir, missing)))
	want := fmt.Sprintf(`{"files":[{"path":%q,"access":"readable"},{"path":%q,"access":"readable"},{"path":"relative.txt","access":"denied","message":"the path is not absolute"},{"path":%q,"access":"denied","message":%q},{"path":"","access":"denied","message":"the path is not absolute"}]}`, file, dir, missing, notFound.Error()+", and the request has no token")
	if err != nil || rexJSON(t, got) != want {
		t.Errorf("grant:\n%s %v\nwant\n%s", rexJSON(t, got), err, want)
	}
	if got, err := s.RexCall(ctx, "", "server.apple.grant_file_access", json.RawMessage(`{}`)); err != nil || rexJSON(t, got) != `{"files":[]}` {
		t.Errorf("no files: %s %v", rexJSON(t, got), err)
	}
	many := `{"files":[` + strings.TrimSuffix(strings.Repeat(`{"path":"/"},`, 257), ",") + `]}`
	if _, err := s.RexCall(ctx, "", "server.apple.grant_file_access", json.RawMessage(many)); err == nil || err.Error() != "server.apple.grant_file_access names 257 files, more than the 256 it accepts" || err.(*fault).code != 400 {
		t.Errorf("257 files: %v", err)
	}
	got, err = s.RexCall(ctx, "", "server.apple.privacy_status", json.RawMessage(`{"x":1}`))
	if err != nil {
		t.Fatal(err)
	}
	want = `{"services":[]}`
	if runtime.GOOS == "darwin" {
		// Without the helper command, the server can't tell.
		want = `{"services":[{"service":"full_disk_access","status":"unknown"},{"service":"screen_recording","status":"unknown"},{"service":"microphone","status":"unknown"},{"service":"camera","status":"unknown"}]`
	}
	if !strings.HasPrefix(rexJSON(t, got), want) {
		t.Errorf("privacy status %s, want %s", rexJSON(t, got), want)
	}
}
