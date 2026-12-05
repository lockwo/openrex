package settings

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/lockwo/openrex/internal/testtemp"
)

func TestPrivateCredential(t *testing.T) {
	dir := testtemp.Dir(t)
	for _, k := range []string{"HOME", "APPDATA", "XDG_CONFIG_HOME"} {
		t.Setenv(k, dir)
	}
	t.Setenv("OPENREX_TOKEN", "")
	if _, err := Token(false); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected missing credential error: %v", err)
	}
	token, err := Token(true)
	if err != nil || len(token) < 32 {
		t.Fatal(err)
	}
	again, err := Token(false)
	if err != nil || again != token {
		t.Fatal("credential did not persist", err)
	}
	path, _ := Dir()
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(path, "token"), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := Token(false); err == nil {
			t.Error("accepted world-readable token")
		}
	}
}
func TestEndpoint(t *testing.T) {
	for _, u := range []string{"http://host.example:1234", "https://user:pass@server", "https://server/?token=secret"} {
		t.Setenv("OPENREX_URL", u)
		if _, err := Endpoint(); err == nil {
			t.Error("accepted", u)
		}
	}
	for _, u := range []string{"https://server:7731", "http://[::1]:7731", "http://127.0.0.1:7731"} {
		t.Setenv("OPENREX_URL", u)
		if s, err := Endpoint(); s != u || err != nil {
			t.Fatal(s, err)
		}
	}
}
