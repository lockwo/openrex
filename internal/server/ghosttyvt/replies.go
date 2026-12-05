package ghosttyvt

// #include "vt.h"
import "C"

import (
	"bytes"
	"fmt"
	"unsafe"
)

// Ghostty answers the program's queries (device attributes, XTVERSION,
// mode, color, cursor and size reports, XTGETTCAP, DECRQSS) through its
// write_pty callback, as Rex's server does with libghostty. vt.c collects
// what it writes and answers the XTVERSION, size and color scheme
// callbacks from the terminal's settings.

// TakeReplies returns what Ghostty wrote back to the program since the
// last call, in order.
func (t *Terminal) TakeReplies() []byte {
	vt := t.vt
	if vt.replies_len == 0 {
		return nil
	}
	r := bytes.Clone(unsafe.Slice((*byte)(vt.replies), int(vt.replies_len)))
	vt.replies_len = 0
	return r
}

// SetXtversion sets the name and version XTVERSION reports.
func (t *Terminal) SetXtversion(s string) error {
	if len(s) > C.OPENREX_XTVERSION_MAX {
		return fmt.Errorf("XTVERSION %q is too long", s)
	}
	t.vt.xtversion_len = C.size_t(copy(unsafe.Slice((*byte)(&t.vt.xtversion[0]), len(t.vt.xtversion)), s))
	return nil
}

// SetTerminfoName sets the terminal type XTGETTCAP reports for TN.
func (t *Terminal) SetTerminfoName(s string) error {
	if len(s) > 128 {
		return fmt.Errorf("terminal name %q is too long", s)
	}
	return checked("ghostty_terminal_set", C.openrex_set_string(t.vt, C.GHOSTTY_TERMINAL_OPT_TERMINFO_NAME, stringPtr(s), C.size_t(len(s))))
}

// SetColorScheme sets the scheme a color scheme query (CSI ? 996 n) hears.
func (t *Terminal) SetColorScheme(light bool) { t.vt.light = C.bool(light) }
