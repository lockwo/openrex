// Package term mirrors Rex's terminal emulator types that block method
// arguments name.
package term

// DefaultColors is a terminal's theme: set_theme's arguments.
type DefaultColors struct {
	Scheme     string   `json:"scheme"`
	Foreground string   `json:"foreground"`
	Background string   `json:"background"`
	Cursor     string   `json:"cursor"`
	Palette    []string `json:"palette"`
}
