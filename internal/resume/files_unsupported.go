//go:build !linux && !windows && !darwin && !freebsd

package resume

import "os"

func safeNode(string, os.FileInfo, bool) bool { return false }
