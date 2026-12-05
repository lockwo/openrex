package ghosttyvt

// #include "vt.h"
//
// static GhosttyResult rex_scroll_viewport(GhosttyTerminal t, intptr_t rows) {
// 	GhosttyTerminalScrollViewport b = {0};
// 	b.tag = GHOSTTY_TERMINAL_SCROLL_VIEWPORT_DELTA;
// 	b.value.delta = rows;
// 	return ghostty_terminal_scroll_viewport(t, b);
// }
import "C"

import "unsafe"

// Terminal options of libghostty-vt's terminal.h C ABI.
const (
	OptionForeground = C.GHOSTTY_TERMINAL_OPT_COLOR_FOREGROUND
	OptionBackground = C.GHOSTTY_TERMINAL_OPT_COLOR_BACKGROUND
	OptionCursor     = C.GHOSTTY_TERMINAL_OPT_COLOR_CURSOR
	OptionPalette    = C.GHOSTTY_TERMINAL_OPT_COLOR_PALETTE
)

// get reads a terminal data value into out.
func (t *Terminal) get(data C.GhosttyTerminalData, out unsafe.Pointer) error {
	return checked("ghostty_terminal_get", C.ghostty_terminal_get(t.term, data, out))
}

func (t *Terminal) set(option C.GhosttyTerminalOption, value unsafe.Pointer) error {
	return checked("ghostty_terminal_set", C.ghostty_terminal_set(t.term, option, value))
}

// CursorRow is the cursor's row on the screen, from 0.
func (t *Terminal) CursorRow() (int, error) {
	var y C.uint16_t
	err := t.get(C.GHOSTTY_TERMINAL_DATA_CURSOR_Y, unsafe.Pointer(&y))
	return int(y), err
}

// AltScreen reports whether the alternate screen is showing.
func (t *Terminal) AltScreen() (bool, error) {
	var screen C.GhosttyTerminalScreen
	err := t.get(C.GHOSTTY_TERMINAL_DATA_ACTIVE_SCREEN, unsafe.Pointer(&screen))
	return err == nil && screen == C.GHOSTTY_TERMINAL_SCREEN_ALTERNATE, err
}

// ScrollViewport moves the viewport rows down the scrollback, or up when
// rows is negative. It stops at either end.
func (t *Terminal) ScrollViewport(rows int) error {
	return checked("ghostty_terminal_scroll_viewport", C.rex_scroll_viewport(t.term, C.intptr_t(rows)))
}

func modeConfig(number uint16, ansi bool) C.GhosttyTerminalModeConfig {
	tag := number & 0x7fff
	if ansi {
		tag |= 0x8000
	}
	return C.GhosttyTerminalModeConfig{mode: C.GhosttyMode(tag)}
}

// Mode reports whether a mode is set. ANSI modes and DEC private modes
// are numbered separately.
func (t *Terminal) Mode(number uint16, ansi bool) (bool, error) {
	m := modeConfig(number, ansi)
	err := t.get(C.GHOSTTY_TERMINAL_DATA_MODE, unsafe.Pointer(&m))
	return err == nil && bool(m.value), err
}

// DefaultPalette is the built-in 256-color palette.
func (t *Terminal) DefaultPalette() ([256][3]byte, error) {
	var c [256]C.GhosttyColorRgb
	var p [256][3]byte
	if err := t.get(C.GHOSTTY_TERMINAL_DATA_COLOR_PALETTE_DEFAULT, unsafe.Pointer(&c)); err != nil {
		return p, err
	}
	for i, rgb := range c {
		p[i] = [3]byte{byte(rgb.r), byte(rgb.g), byte(rgb.b)}
	}
	return p, nil
}

// SetColor sets the default foreground, background or cursor color, or
// returns it to the built-in color when rgb is nil.
func (t *Terminal) SetColor(option uint64, rgb *[3]byte) error {
	var value unsafe.Pointer
	var c C.GhosttyColorRgb
	if rgb != nil {
		c = C.GhosttyColorRgb{r: C.uint8_t(rgb[0]), g: C.uint8_t(rgb[1]), b: C.uint8_t(rgb[2])}
		value = unsafe.Pointer(&c)
	}
	return t.set(C.GhosttyTerminalOption(option), value)
}

// SetPalette replaces the default palette, or returns it to the built-in
// one when p is nil.
func (t *Terminal) SetPalette(p *[256][3]byte) error {
	var value unsafe.Pointer
	var c [256]C.GhosttyColorRgb
	if p != nil {
		for i, rgb := range p {
			c[i] = C.GhosttyColorRgb{r: C.uint8_t(rgb[0]), g: C.uint8_t(rgb[1]), b: C.uint8_t(rgb[2])}
		}
		value = unsafe.Pointer(&c)
	}
	return t.set(C.GHOSTTY_TERMINAL_OPT_COLOR_PALETTE, value)
}

// SetModeDefault makes a mode start, and come back after a reset, set or
// reset.
func (t *Terminal) SetModeDefault(number uint16, ansi bool, on bool) error {
	m := modeConfig(number, ansi)
	m.value = C.bool(on)
	return t.set(C.GHOSTTY_TERMINAL_OPT_MODE_DEFAULT, unsafe.Pointer(&m))
}
