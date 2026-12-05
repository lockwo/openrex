// Package ghosttyvt maintains the actual Ghostty state used for Rex snapshots.
// It links libghostty-vt natively through cgo, as Rex 1.0.1 does: version
// 1.0.3-dev+c50ec0bb5, the 1.0.2 release with the one later libghostty-vt
// change Rex's build has. tools/ghostty/build.sh builds the static library
// for each target into lib/ from pinned, checksum-verified sources. See
// LICENSE. vt.c holds the C side: it answers the program's queries from
// each terminal's own state, so Ghostty never calls into Go and keeps no Go
// memory past a call.
package ghosttyvt

/*
#cgo CFLAGS: -I${SRCDIR}/lib/include -DGHOSTTY_STATIC
#cgo darwin,amd64 LDFLAGS: ${SRCDIR}/lib/darwin_amd64/libghostty-vt.a
#cgo darwin,arm64 LDFLAGS: ${SRCDIR}/lib/darwin_arm64/libghostty-vt.a
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/lib/linux_amd64/libghostty-vt.a
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/lib/linux_arm64/libghostty-vt.a
#cgo freebsd,amd64 LDFLAGS: ${SRCDIR}/lib/freebsd_amd64/libghostty-vt.a
#cgo freebsd,arm64 LDFLAGS: ${SRCDIR}/lib/freebsd_arm64/libghostty-vt.a
#cgo windows,amd64 LDFLAGS: ${SRCDIR}/lib/windows_amd64/libghostty-vt.a -lntdll
#cgo windows,arm64 LDFLAGS: ${SRCDIR}/lib/windows_arm64/libghostty-vt.a -lntdll
#include <stdlib.h>
#include "vt.h"
*/
import "C"

import (
	"bytes"
	"errors"
	"fmt"
	"unsafe"
)

// Terminal is accessed only under the PTY's lock.
type Terminal struct {
	vt   *C.openrex_vt
	term C.GhosttyTerminal
}

func resultError(name string, r C.GhosttyResult) error {
	return fmt.Errorf("%s: Ghostty result %d", name, int(r))
}

// failed turns the result of a vt.c call into an error naming the Ghostty
// call that failed.
func failed(r C.GhosttyResult, fn *C.char) error {
	if r == C.GHOSTTY_SUCCESS {
		return nil
	}
	return resultError(C.GoString(fn), r)
}

func checked(name string, r C.GhosttyResult) error {
	if r != C.GHOSTTY_SUCCESS {
		return resultError(name, r)
	}
	return nil
}

func New(cols, rows int) (*Terminal, error) {
	var vt *C.openrex_vt
	var fn *C.char
	if err := failed(C.openrex_vt_new(C.uint16_t(cols), C.uint16_t(rows), &vt, &fn), fn); err != nil {
		return nil, err
	}
	return &Terminal{vt: vt, term: vt.term}, nil
}

func (t *Terminal) Close() {
	if t.vt != nil {
		C.openrex_vt_free(t.vt)
		t.vt, t.term = nil, nil
	}
}

func (t *Terminal) Resize(cols, rows, w, h int) error {
	t.vt.size = C.GhosttySizeReportSize{rows: C.uint16_t(rows), columns: C.uint16_t(cols), cell_width: C.uint32_t(w), cell_height: C.uint32_t(h)}
	return checked("ghostty_terminal_resize", C.ghostty_terminal_resize(t.term, C.uint16_t(cols), C.uint16_t(rows), C.uint32_t(w), C.uint32_t(h)))
}

// bytesPtr is p's first byte for a C call, which may not keep it.
func bytesPtr(p []byte) *C.uint8_t {
	if len(p) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&p[0]))
}

// stringPtr is s's first byte for a C call, which may only read it.
func stringPtr(s string) *C.uint8_t {
	return (*C.uint8_t)(unsafe.Pointer(unsafe.StringData(s)))
}

func (t *Terminal) Write(p []byte) error {
	C.ghostty_terminal_vt_write(t.term, bytesPtr(p), C.size_t(len(p)))
	if t.vt.replies_failed {
		return errors.New("Ghostty replies: out of memory")
	}
	return nil
}

// Ground writes up to the first point where a control sequence can safely be
// inserted, never between bytes of an incomplete UTF-8 character.
func (t *Terminal) Ground(p []byte) (n int, atGround bool, err error) {
	stop := C.GhosttyTerminalWriteStop{size: C.sizeof_GhosttyTerminalWriteStop}
	result := C.ghostty_terminal_vt_write_until(t.term, bytesPtr(p), C.size_t(len(p)), C.GHOSTTY_TERMINAL_BOUNDARY_GROUND, &stop)
	used, reached := int(stop.consumed), stop.reached != 0
	if used > len(p) || result != C.GHOSTTY_SUCCESS && (result != C.GHOSTTY_NO_VALUE || used != len(p) || reached) {
		return 0, false, fmt.Errorf("Ghostty boundary result %d", int(result))
	}
	if t.vt.replies_failed {
		return 0, false, errors.New("Ghostty replies: out of memory")
	}
	return used, reached, nil
}

// takeAlloc copies and releases a result Ghostty allocated with its
// default allocator.
func takeAlloc(ptr *C.uint8_t, n C.size_t) []byte {
	if ptr == nil {
		return nil
	}
	defer C.ghostty_free(nil, ptr, n)
	return bytes.Clone(unsafe.Slice((*byte)(ptr), int(n)))
}

func (t *Terminal) Snapshot() ([]byte, error) {
	var ptr *C.uint8_t
	var n C.size_t
	if err := checked("ghostty_snapshot_encode_alloc", C.ghostty_snapshot_encode_alloc(t.term, nil, &ptr, &n)); err != nil {
		return nil, err
	}
	return takeAlloc(ptr, n), nil
}

// restore replaces the terminal's state with a decoded snapshot.
func (t *Terminal) restore(snapshot []byte) error {
	var decoder C.GhosttySnapshotDecoder
	if err := checked("ghostty_snapshot_decoder_new_buf", C.ghostty_snapshot_decoder_new_buf(nil, &decoder, bytesPtr(snapshot), C.size_t(len(snapshot)))); err != nil {
		return err
	}
	defer C.ghostty_snapshot_decoder_free(decoder)
	var term C.GhosttyTerminal
	if err := checked("ghostty_snapshot_decoder_decode", C.ghostty_snapshot_decoder_decode(decoder, &term)); err != nil {
		return err
	}
	C.ghostty_terminal_free(t.term)
	t.vt.term, t.term = term, term
	return nil
}
