package endpoint

import (
	"path/filepath"
	"runtime"
	"testing"
)

// The messages are Rex's, so that a bad endpoint reads the same.
func TestParseMatchesRexMessages(t *testing.T) {
	for raw, want := range map[string]string{
		"tcp://127.0.0.1:0":       `unsupported server endpoint scheme "tcp"`,
		"foo":                     `parsing TCP listen address "foo": address foo: missing port in address`,
		"unix://rel.sock":         `Unix server endpoint "unix://rel.sock" must not include a host`,
		"unix://":                 `Unix server endpoint "unix://" must contain an absolute path`,
		"unix:///a.sock?x=1":      `server endpoint "unix:///a.sock?x=1" must not include a query or fragment`,
		"http://:0":               `server endpoint "http://:0" must include a host`,
		"http://127.0.0.1:0/path": "HTTP listen endpoints must not include a path",
		"tailnet://x":             `tailnet endpoint "tailnet://x" requires a host:port (host may be empty)`,
		"tailnet-serve://rel":     `tailnet-serve endpoint "tailnet-serve://rel" must contain an absolute path and no host`,
		"login-server://x":        `login-server endpoint "login-server://x" must contain an absolute path and no host`,
		"ssh://x":                 `listen endpoint "ssh://x" is an ssh:// URL, which only a client can use. A server listens on its own socket, and clients reach it through ssh`,
	} {
		if _, err := Parse(raw); err == nil || err.Error() != want {
			t.Errorf("Parse(%q) = %v, want %q", raw, err, want)
		}
	}
	if runtime.GOOS != "windows" {
		if _, err := Parse(`\\.\pipe\foo`); err == nil || err.Error() != "named-pipe listeners are Windows-only: npipe:////./pipe/foo" {
			t.Errorf("pipe: %v", err)
		}
	}
}

func TestParseKinds(t *testing.T) {
	kinds := map[string]Endpoint{
		"/run/rex/server.sock":        {Kind: Unix, Path: "/run/rex/server.sock"},
		"unix:///tmp/a b/s.sock":      {Kind: Unix, Path: "/tmp/a b/s.sock"},
		":7297":                       {Kind: TCP, Addr: ":7297"},
		"http://10.0.0.5:7297":        {Kind: TCP, Addr: "10.0.0.5:7297"},
		"http://localhost":            {Kind: TCP, Addr: "localhost:80"},
		"tailnet://:7297":             {Kind: Tailnet, Addr: ":7297"},
		"tailnet-serve:///run/s.sock": {Kind: TailnetServe, Path: "/run/s.sock"},
	}
	if runtime.GOOS == "windows" {
		// A socket on a drive, as a path and as a file URL spells it.
		kinds[`C:\rex\a b\s.sock`] = Endpoint{Kind: Unix, Path: `C:\rex\a b\s.sock`}
		kinds["unix:///C:/rex/a%20b/s.sock"] = Endpoint{Kind: Unix, Path: `C:\rex\a b\s.sock`}
	}
	for raw, want := range kinds {
		got, err := Parse(raw)
		want.Raw = raw
		// A path is the platform's: \run\rex\server.sock on Windows.
		want.Path = filepath.FromSlash(want.Path)
		if err != nil || got != want {
			t.Errorf("Parse(%q) = %+v, %v; want %+v", raw, got, err, want)
		}
	}
	if e, _ := Parse("unix:///tmp/a b/s.sock"); e.String() != "unix:///tmp/a%20b/s.sock" {
		t.Errorf("String() = %q", e.String())
	}
	if runtime.GOOS == "windows" {
		if e, _ := Parse(`C:\rex\a b\s.sock`); e.String() != "unix:///C:/rex/a%20b/s.sock" {
			t.Errorf("String() = %q", e.String())
		}
	}
}
