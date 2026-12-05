package ghosttyvt

// #include "vt.h"
import "C"

import "unsafe"

// EncodePaste prepares pasted text for the program as Ghostty does: unsafe
// control bytes become spaces, and the text is wrapped in bracketed paste
// markers when bracketed, or has its newlines turned into carriage returns
// when not.
func (t *Terminal) EncodePaste(text string, bracketed bool) ([]byte, error) {
	// Ghostty edits the text in place, so it gets a copy.
	data := []byte(text)
	out := make([]byte, 2*len(text)+16)
	for {
		var written C.size_t
		r := C.ghostty_paste_encode((*C.char)(unsafe.Pointer(bytesPtr(data))), C.size_t(len(data)), C.bool(bracketed), bytesPtr(out), C.size_t(len(out)), &written)
		if r == C.GHOSTTY_OUT_OF_SPACE && int(written) > len(out) {
			out = make([]byte, int(written))
			continue
		}
		if err := checked("ghostty_paste_encode", r); err != nil {
			return nil, err
		}
		return out[:written:written], nil
	}
}
