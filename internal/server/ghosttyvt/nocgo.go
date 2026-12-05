//go:build !cgo

package ghosttyvt

// The terminal emulator is libghostty-vt, linked through cgo: build with
// CGO_ENABLED=1 after tools/ghostty/build.sh (make build runs it).
var _ = libghosttyVTNeedsCgo
