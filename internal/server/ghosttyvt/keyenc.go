package ghosttyvt

// #include "vt.h"
import "C"

// Key actions (GhosttyKeyAction).
const (
	KeyRelease = C.GHOSTTY_KEY_ACTION_RELEASE
	KeyPress   = C.GHOSTTY_KEY_ACTION_PRESS
	KeyRepeat  = C.GHOSTTY_KEY_ACTION_REPEAT
)

// ModCapsLock and ModNumLock complete the GhosttyMods bits after ModSuper.
const (
	ModCapsLock = C.GHOSTTY_MODS_CAPS_LOCK
	ModNumLock  = C.GHOSTTY_MODS_NUM_LOCK
)

// KeyReport is one key event for the program in the terminal.
type KeyReport struct {
	Action         int
	Key            int // an index in KeyNames
	Mods, Consumed uint16
	Composing      bool
	Text           string
	Unshifted      uint32 // the key's codepoint without modifiers
}

// EncodeKey encodes a key event as the terminal's modes and keyboard
// protocol ask for. It is empty when the event types nothing.
func (t *Terminal) EncodeKey(k KeyReport) ([]byte, error) {
	// Room for the sequence and the text, which the Kitty protocol may
	// report as decimal codepoints. A short buffer is retried at the size
	// Ghostty asks for.
	buf := make([]byte, 64+8*len(k.Text))
	for {
		var written C.size_t
		var fn *C.char
		r := C.openrex_encode_key(t.vt, C.int(k.Action), C.int(k.Key), C.GhosttyMods(k.Mods), C.GhosttyMods(k.Consumed),
			C.bool(k.Composing), stringPtr(k.Text), C.size_t(len(k.Text)), C.uint32_t(k.Unshifted),
			bytesPtr(buf), C.size_t(len(buf)), &written, &fn)
		if r == C.GHOSTTY_OUT_OF_SPACE && int(written) > len(buf) {
			buf = make([]byte, int(written))
			continue
		}
		if err := failed(r, fn); err != nil {
			return nil, err
		}
		return buf[:written:written], nil
	}
}
