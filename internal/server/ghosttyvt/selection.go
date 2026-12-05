package ghosttyvt

// #include "vt.h"
import "C"

import "unsafe"

// Selection gestures, hyperlinks and mouse reports through libghostty-vt's
// selection.h, grid_ref.h and mouse/*.h C ABI.

// Gesture events.
const (
	GesturePress   = C.GHOSTTY_SELECTION_GESTURE_EVENT_TYPE_PRESS
	GestureRelease = C.GHOSTTY_SELECTION_GESTURE_EVENT_TYPE_RELEASE
	GestureDrag    = C.GHOSTTY_SELECTION_GESTURE_EVENT_TYPE_DRAG
)

// Mouse actions and the GhosttyMods bits a mouse report carries.
const (
	MousePress   = C.GHOSTTY_MOUSE_ACTION_PRESS
	MouseRelease = C.GHOSTTY_MOUSE_ACTION_RELEASE
	MouseMotion  = C.GHOSTTY_MOUSE_ACTION_MOTION

	ModShift = C.GHOSTTY_MODS_SHIFT
	ModCtrl  = C.GHOSTTY_MODS_CTRL
	ModAlt   = C.GHOSTTY_MODS_ALT
	ModSuper = C.GHOSTTY_MODS_SUPER
)

// Geometry is what a drag needs of the rendered terminal.
type Geometry struct {
	Columns, CellWidth, ScreenHeight uint32
}

// SelectionGesture applies a press, drag or release at the viewport cell
// col,row. x,y is the pointer in surface pixels, for a press or drag; now
// is the press time in nanoseconds. A press or drag installs the selection
// it makes, or clears the terminal's selection when it makes none.
func (t *Terminal) SelectionGesture(kind, col, row int, x, y float64, now uint64, g Geometry) error {
	geometry := C.GhosttySelectionGestureGeometry{columns: C.uint32_t(g.Columns), cell_width: C.uint32_t(g.CellWidth), screen_height: C.uint32_t(g.ScreenHeight)}
	var sel C.GhosttySelection
	var fn *C.char
	r := C.openrex_gesture(t.vt, C.int(kind), C.uint16_t(col), C.uint32_t(row), C.double(x), C.double(y), C.uint64_t(now), geometry, &sel, &fn)
	switch {
	case r == C.GHOSTTY_NO_VALUE && kind == GestureRelease:
		return nil
	case r == C.GHOSTTY_NO_VALUE:
		return t.ClearSelection()
	case r != C.GHOSTTY_SUCCESS:
		return failed(r, fn)
	}
	return t.setSelection(&sel)
}

func (t *Terminal) setSelection(sel *C.GhosttySelection) error {
	return t.set(C.GHOSTTY_TERMINAL_OPT_SELECTION, unsafe.Pointer(sel))
}

// ClearSelection clears the terminal's selection.
func (t *Terminal) ClearSelection() error { return t.setSelection(nil) }

// gestureGet reads one value of the gesture. An unset value stays zero.
func (t *Terminal) gestureGet(data C.GhosttySelectionGestureData, out unsafe.Pointer) error {
	r := C.ghostty_selection_gesture_get(t.vt.gesture, t.term, data, out)
	if r == C.GHOSTTY_NO_VALUE {
		return nil
	}
	return checked("ghostty_selection_gesture_get", r)
}

// GestureActive reports whether a click sequence is in progress: from a
// press until the gesture is reset.
func (t *Terminal) GestureActive() (bool, error) {
	if t.vt.gesture == nil {
		return false, nil
	}
	var clicks C.uint8_t
	err := t.gestureGet(C.GHOSTTY_SELECTION_GESTURE_DATA_CLICK_COUNT, unsafe.Pointer(&clicks))
	return err == nil && clicks != 0, err
}

// GestureState reports whether the last gesture dragged and whether it
// selects more than cells, as a double or triple click does.
func (t *Terminal) GestureState() (dragged, byUnit bool, err error) {
	if t.vt.gesture == nil {
		return false, false, nil
	}
	var drag C.bool
	if err := t.gestureGet(C.GHOSTTY_SELECTION_GESTURE_DATA_DRAGGED, unsafe.Pointer(&drag)); err != nil {
		return false, false, err
	}
	var behavior C.GhosttySelectionGestureBehavior
	if err := t.gestureGet(C.GHOSTTY_SELECTION_GESTURE_DATA_BEHAVIOR, unsafe.Pointer(&behavior)); err != nil {
		return false, false, err
	}
	return bool(drag), behavior != C.GHOSTTY_SELECTION_GESTURE_BEHAVIOR_CELL, nil
}

// SelectedText is the text of the terminal's selection, unwrapped and with
// trailing spaces trimmed. ok is false when nothing is selected.
func (t *Terminal) SelectedText(limit int) (text string, ok bool, err error) {
	var sel C.GhosttySelection
	r := C.ghostty_terminal_get(t.term, C.GHOSTTY_TERMINAL_DATA_SELECTION, unsafe.Pointer(&sel))
	if r == C.GHOSTTY_NO_VALUE {
		return "", false, nil
	}
	if err := checked("ghostty_terminal_get", r); err != nil {
		return "", false, err
	}
	text, err = t.format(C.GHOSTTY_FORMATTER_FORMAT_PLAIN, true, true, 0, &sel, limit)
	return text, err == nil, err
}

// HyperlinkAt is the URI of the OSC 8 link at the viewport cell col,row,
// or "" when it has none.
func (t *Terminal) HyperlinkAt(col, row int) (string, error) {
	var ref C.GhosttyGridRef
	if err := checked("ghostty_terminal_grid_ref", C.openrex_grid_ref(t.term, C.uint16_t(col), C.uint32_t(row), &ref)); err != nil {
		return "", err
	}
	buf := make([]byte, 256)
	for {
		var written C.size_t
		r := C.ghostty_grid_ref_hyperlink_uri(&ref, bytesPtr(buf), C.size_t(len(buf)), &written)
		switch {
		case r == C.GHOSTTY_OUT_OF_SPACE && int(written) > len(buf):
			buf = make([]byte, int(written))
			continue
		case r == C.GHOSTTY_NO_VALUE:
			return "", nil
		case r != C.GHOSTTY_SUCCESS:
			return "", resultError("ghostty_grid_ref_hyperlink_uri", r)
		}
		return string(buf[:written]), nil
	}
}

// MouseTracking reports whether the program asked for mouse reports.
func (t *Terminal) MouseTracking() (bool, error) {
	var on C.bool
	err := t.get(C.GHOSTTY_TERMINAL_DATA_MOUSE_TRACKING, unsafe.Pointer(&on))
	return err == nil && bool(on), err
}

// MouseReport is one mouse event for the program in the terminal.
type MouseReport struct {
	Action     int
	Button     int // 0 when unknown
	Mods       uint16
	X, Y       float32
	AnyPressed bool
	// The rendered size: the screen and one cell in pixels.
	Width, Height, CellWidth, CellHeight uint32
}

// EncodeMouse encodes a mouse event as the program's tracking mode and
// format ask for. It is empty when the program doesn't want the event.
func (t *Terminal) EncodeMouse(m MouseReport) ([]byte, error) {
	// The longest report, SGR with pixel coordinates, is far shorter.
	// Encoding again after running out of room would lose the
	// encoder's record of the last cell, so there is one try.
	var buf [256]byte
	var written C.size_t
	var fn *C.char
	r := C.openrex_encode_mouse(t.vt, C.int(m.Action), C.int(m.Button), C.GhosttyMods(m.Mods), C.float(m.X), C.float(m.Y),
		C.bool(m.AnyPressed), C.uint32_t(m.Width), C.uint32_t(m.Height), C.uint32_t(m.CellWidth), C.uint32_t(m.CellHeight),
		(*C.uint8_t)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)), &written, &fn)
	if err := failed(r, fn); err != nil {
		return nil, err
	}
	return append([]byte(nil), buf[:written]...), nil
}
