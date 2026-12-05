package endpoint

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// pipeName is \\.\pipe\rex-SID, with a suffix for a REX_RUNTIME_DIR so that
// servers with different runtime directories do not collide.
func pipeName() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	name := `\\.\pipe\rex-` + u.User.Sid.String()
	if dir := os.Getenv("REX_RUNTIME_DIR"); dir != "" {
		if abs, err := filepath.Abs(dir); err == nil {
			dir = abs
		}
		sum := sha256.Sum256([]byte(dir))
		name += "-" + hex.EncodeToString(sum[:4])
	}
	return name, nil
}
