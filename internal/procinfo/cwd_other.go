//go:build !linux && !windows && !freebsd && (!darwin || !cgo)

package procinfo

func cwd(int) string { return "" }
