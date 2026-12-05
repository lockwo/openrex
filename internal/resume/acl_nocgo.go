//go:build !cgo && (darwin || freebsd)

package resume

func aclOK(string, bool) bool   { return false }
func ordinaryImage(string) bool { return false }
