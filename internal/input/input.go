// Package input mirrors the reference Rex server's key and mouse event
// types. Its decoding errors name these types, so events decode through
// types with the same names to report the same errors.
package input

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
)

// Action is a key event's action: press, release or repeat. A left-out
// action is a press.
type Action string

var actionNames = []string{"press", "release", "repeat"}

// UnmarshalJSON accepts the actions Rex knows, as DecodeEnum reads them.
func (a *Action) UnmarshalJSON(b []byte) error {
	n, err := DecodeEnum(b, actionNames, "key action")
	if err == nil {
		*a = Action(actionNames[n])
	}
	return err
}

// DecodeEnum reads an event enum, such as a key or mouse action, as Rex
// does: by name, or by its index in names given as a number or as a string
// holding one without a leading zero. what names the enum in errors.
func DecodeEnum(b []byte, names []string, what string) (int, error) {
	b = bytes.TrimSpace(b)
	token, quoted := string(b), false
	if len(b) >= 2 && b[0] == '"' && b[len(b)-1] == '"' && !bytes.ContainsRune(b[1:len(b)-1], '\\') {
		token, quoted = string(b[1:len(b)-1]), true
	}
	isNumber := token != "" && (token[0] == '-' || token[0] >= '0' && token[0] <= '9')
	if quoted && len(token) > 1 && token[0] == '0' {
		isNumber = false
	}
	if isNumber {
		n, err := strconv.Atoi(token)
		if err != nil {
			return 0, fmt.Errorf("decoding integer value: %w", err)
		}
		if n < 0 || n >= len(names) {
			return 0, fmt.Errorf("unknown %s %d", what, n)
		}
		return n, nil
	}
	var s string
	if string(b) != "null" {
		if err := json.Unmarshal(b, &s); err != nil {
			return 0, fmt.Errorf("decoding %s: %w", what, err)
		}
	}
	for i, name := range names {
		if s == name {
			return i, nil
		}
	}
	return 0, fmt.Errorf("unknown %s %q", what, s)
}

// Mods is a key event's modifiers, such as ctrl+shift.
type Mods string

// UnmarshalText takes the modifiers as given: delivery ignores ones it
// doesn't know.
func (m *Mods) UnmarshalText(b []byte) error {
	*m = Mods(b)
	return nil
}

// Key is a key's physical name, such as key_g.
type Key string

// UnmarshalText takes the name as given: delivery ignores keys it doesn't
// know.
func (k *Key) UnmarshalText(b []byte) error {
	*k = Key(b)
	return nil
}

// KeyEvent is a key event a client reports.
type KeyEvent struct {
	Action             Action `json:"action"`
	Composing          bool   `json:"composing"`
	ConsumedMods       Mods   `json:"consumed_mods"`
	Key                Key    `json:"key"`
	Mods               Mods   `json:"mods"`
	Text               string `json:"text"`
	UnshiftedCodepoint int32  `json:"unshifted_codepoint"`
}

// MouseButton is a mouse event's button, such as left.
type MouseButton string

// UnmarshalText takes the name as given: delivery ignores buttons it
// doesn't know.
func (b *MouseButton) UnmarshalText(t []byte) error {
	*b = MouseButton(t)
	return nil
}

// Pixel is an event's position in pixels from the block's top-left corner.
type Pixel struct {
	X int `json:"x"`
	Y int `json:"y"`
}

// WheelDeltaMode is the unit of a wheel event's deltas: pixel, line or
// page. Left out, it is pixel.
type WheelDeltaMode int

// The wheel delta modes, in the order Rex numbers them.
const (
	WheelPixel WheelDeltaMode = iota
	WheelLine
	WheelPage
)

var wheelDeltaModeNames = []string{"pixel", "line", "page"}

// UnmarshalJSON accepts the modes Rex knows, as DecodeEnum reads them.
func (m *WheelDeltaMode) UnmarshalJSON(b []byte) error {
	n, err := DecodeEnum(b, wheelDeltaModeNames, "wheel delta mode")
	*m = WheelDeltaMode(n)
	return err
}

// WheelEvent is a block.event wheel payload: how far to scroll, where the
// pointer is and the modifiers held. Unknown fields are ignored.
type WheelEvent struct {
	DeltaMode WheelDeltaMode `json:"delta_mode"`
	DeltaX    float64        `json:"delta_x"`
	DeltaY    float64        `json:"delta_y"`
	X         int            `json:"x"`
	Y         int            `json:"y"`
	Pixel     *Pixel         `json:"pixel"`
	Mods      Mods           `json:"mods"`
}
