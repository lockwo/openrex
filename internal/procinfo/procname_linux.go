package procinfo

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// procName is Name's fast path: its executable's name costs a readlink, or
// the process's comm a single file. ok is false when neither can be read.
func procName(pid int) (name string, ok bool) {
	base := "/proc/" + strconv.Itoa(pid) + "/"
	if p, err := os.Readlink(base + "exe"); err == nil && p != "" {
		return filepath.Base(strings.TrimSuffix(p, " (deleted)")), true
	}
	if b, err := os.ReadFile(base + "comm"); err == nil {
		return strings.TrimSuffix(string(b), "\n"), true
	}
	return "", false
}
