//go:build unix && !linux && !darwin && !freebsd

package privatefs

import "os"

// No proof that mode bits capture all effective grants on this platform.
func aclPrivate(*os.File) bool { return false }
