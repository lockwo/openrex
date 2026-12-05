//go:build !linux && !windows && (!cgo || (!darwin && !freebsd))

package resume

func userID() (string, bool)   { return "", false }
func meta(int) (process, bool) { return process{}, false }
