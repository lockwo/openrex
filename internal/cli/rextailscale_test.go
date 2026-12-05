package cli

import (
	"strings"
	"testing"

	qrcode "github.com/skip2/go-qrcode"
)

func TestPairingURL(t *testing.T) {
	https := func(state, url string) *struct {
		State string `json:"state"`
		URL   string `json:"url"`
	} {
		return &struct {
			State string `json:"state"`
			URL   string `json:"url"`
		}{state, url}
	}
	if got, err := pairingURL(&tailscaleStatus{State: "running", HTTPS: https("available", "https://rex.example.ts.net")}, ""); err != nil || got != "https://rex.example.ts.net" {
		t.Fatalf("available: %q %v", got, err)
	}
	for _, tc := range []struct {
		st     *tailscaleStatus
		server string
		want   string
	}{
		{nil, "", "this server does not support Tailscale"},
		{&tailscaleStatus{State: "disabled"}, "", "tailscale is off (turn it on with 'openrex server tailscale on')"},
		{&tailscaleStatus{State: "disabled"}, "my host", "tailscale is off (turn it on with 'openrex -S 'my host' server tailscale on')"},
		{&tailscaleStatus{State: "needs_login", HTTPS: https("pending", "")}, "studio", "tailscale needs you to sign in (run 'openrex -S studio server tailscale login')"},
		{&tailscaleStatus{State: "needs_machine_approval"}, "", "tailscale is waiting for this device to be approved in the admin console"},
		{&tailscaleStatus{State: "running", HTTPS: https("pending", "")}, "", "tailscale HTTPS is not ready yet (try again in a few seconds)"},
		{&tailscaleStatus{State: "starting", HTTPS: https("available", "")}, "", "tailscale HTTPS is not ready yet (try again in a few seconds)"},
	} {
		if _, err := pairingURL(tc.st, tc.server); err == nil || err.Error() != tc.want {
			t.Errorf("%+v %q: got %v, want %s", tc.st, tc.server, err, tc.want)
		}
	}
}

// Without color the code is skip2's own small rendering of a medium-level
// code with dark modules drawn, as Rex prints it. In color the first
// column is a white block, the rest black on white, and the odd last row a
// white top half.
func TestRenderQR(t *testing.T) {
	const address = "https://rex.tail1234.ts.net"
	code, err := qrcode.New(address, qrcode.Medium)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := renderQR(address, false)
	if err != nil {
		t.Fatal(err)
	}
	if want := code.ToSmallString(true); plain != want {
		t.Fatalf("plain rendering:\n%s\nwant:\n%s", plain, want)
	}
	side := len(code.Bitmap())
	colored, err := renderQR(address, true)
	if err != nil {
		t.Fatal(err)
	}
	plainLines := strings.Split(strings.TrimSuffix(plain, "\n"), "\n")
	lines := strings.Split(strings.TrimSuffix(colored, "\n"), "\n")
	if len(lines) != len(plainLines) || side%2 != 1 {
		t.Fatalf("%d colored lines, %d plain, side %d", len(lines), len(plainLines), side)
	}
	for i, line := range lines[:len(lines)-1] {
		if want := "\x1b[38;5;231m█\x1b[38;5;16;48;5;231m" + string([]rune(plainLines[i])[1:]) + "\x1b[0m"; line != want {
			t.Fatalf("colored line %d is %q, want %q", i, line, want)
		}
	}
	if last := lines[len(lines)-1]; last != "\x1b[38;5;231m"+strings.Repeat("▀", side)+"\x1b[0m" {
		t.Fatalf("colored last line %q", last)
	}
}
