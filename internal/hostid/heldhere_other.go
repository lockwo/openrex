//go:build !(darwin || freebsd || linux)

package hostid

// lockHeldHere treats every lock as this machine's own.
func lockHeldHere(string, string) bool { return true }
