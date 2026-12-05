//go:build !linux

package procinfo

// procName has no fast path off Linux; Name reads the process the
// platform's way.
func procName(int) (string, bool) { return "", false }
