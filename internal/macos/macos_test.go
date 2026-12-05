package macos

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

// A service the child doesn't answer, or answers with a status the server
// doesn't know, is reported as unknown.
func TestPreflightInChild(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake helper is a shell script")
	}
	exe := filepath.Join(t.TempDir(), "helper")
	script := "#!/bin/sh\n[ \"$1 $2\" = '__internal tcc-preflight' ] || exit 2\nprintf 'kTCCServiceCamera granted\\nkTCCServiceMicrophone maybe\\nkTCCServiceScreenCapture not_determined\\n'\n"
	if err := os.WriteFile(exe, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	got := PreflightInChild(context.Background(), exe)
	if want := []string{"unknown", "not_determined", "unknown", "granted"}; !slices.Equal(got, want) {
		t.Errorf("statuses %v, want %v", got, want)
	}
	if got := PreflightInChild(context.Background(), ""); !slices.Equal(got, []string{"unknown", "unknown", "unknown", "unknown"}) {
		t.Errorf("without a helper: %v", got)
	}
}
