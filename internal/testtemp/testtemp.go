// Package testtemp gives tests temporary directories under the names the
// filesystem uses for them.
package testtemp

import (
	"path/filepath"
	"runtime"
	"testing"
)

// Dir is t.TempDir() under its long name. Windows may put TEMP below an 8.3
// alias such as C:\Users\RUNNER~1, and private state rejects aliases, so a
// test spells the directory as the filesystem does rather than weakening
// that rule.
func Dir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	if runtime.GOOS != "windows" {
		return dir
	}
	long, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return long
}
