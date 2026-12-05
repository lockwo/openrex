package ghosttyvt

// #include "vt.h"
import "C"

import (
	"errors"
	"unsafe"
)

var ErrFormatLimit = errors.New("formatted terminal exceeds result limit")

// Format uses libghostty-vt's formatter.h C ABI. It operates on the same
// screen, scrollback and parser instance as Snapshot. The C result is
// copied once before it is released.
func (t *Terminal) Format(emit uint32, trim, unwrap bool, extras uint32, limit int) (string, error) {
	return t.format(emit, trim, unwrap, extras, nil, limit)
}

// format formats only selection when it is not nil.
func (t *Terminal) format(emit uint32, trim, unwrap bool, extras uint32, selection *C.GhosttySelection, limit int) (string, error) {
	var ptr *C.uint8_t
	var n C.size_t
	var fn *C.char
	r := C.openrex_format(t.term, C.int(emit), C.bool(unwrap), C.bool(trim), C.uint32_t(extras), selection, &ptr, &n, &fn)
	if err := failed(r, fn); err != nil {
		return "", err
	}
	if ptr == nil {
		return "", nil
	}
	defer C.ghostty_free(nil, ptr, n)
	if uint64(n) > uint64(limit) {
		return "", ErrFormatLimit
	}
	return string(unsafe.Slice((*byte)(ptr), int(n))), nil
}
