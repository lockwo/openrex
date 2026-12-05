package ghosttyvt

import "testing"

// A drag, a double click, a link and a mouse report.
func TestSelectionHyperlinkAndMouse(t *testing.T) {
	vt, err := New(20, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer vt.Close()
	if err := vt.Resize(20, 4, 8, 16); err != nil {
		t.Fatal(err)
	}
	if err := vt.Write([]byte("hello world\r\n\x1b]8;;https://example.com/x\x1b\\link\x1b]8;;\x1b\\ tail\r\n")); err != nil {
		t.Fatal(err)
	}
	g := Geometry{Columns: 20, CellWidth: 8, ScreenHeight: 64}
	if err := vt.SelectionGesture(GesturePress, 0, 0, 0, 8, 1e9, g); err != nil {
		t.Fatal(err)
	}
	if err := vt.SelectionGesture(GestureDrag, 4, 0, 39.9, 8, 0, g); err != nil {
		t.Fatal(err)
	}
	if err := vt.SelectionGesture(GestureRelease, 4, 0, 0, 0, 0, g); err != nil {
		t.Fatal(err)
	}
	if dragged, _, err := vt.GestureState(); err != nil || !dragged {
		t.Fatalf("dragged = %v, %v", dragged, err)
	}
	if text, ok, err := vt.SelectedText(1 << 20); err != nil || !ok || text != "hello" {
		t.Fatalf("selected %q %v %v", text, ok, err)
	}
	// A second click within the repeat interval selects the word.
	for _, at := range []uint64{5e9, 5e9 + 1e8} {
		if err := vt.SelectionGesture(GesturePress, 8, 0, 68, 8, at, g); err != nil {
			t.Fatal(err)
		}
		if err := vt.SelectionGesture(GestureRelease, 8, 0, 0, 0, 0, g); err != nil {
			t.Fatal(err)
		}
	}
	if _, byUnit, err := vt.GestureState(); err != nil || !byUnit {
		t.Fatalf("by unit = %v, %v", byUnit, err)
	}
	if text, _, err := vt.SelectedText(1 << 20); err != nil || text != "world" {
		t.Fatalf("word %q %v", text, err)
	}
	if err := vt.ClearSelection(); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := vt.SelectedText(1 << 20); err != nil || ok {
		t.Fatalf("cleared selection still there: %v %v", ok, err)
	}
	if url, err := vt.HyperlinkAt(1, 1); err != nil || url != "https://example.com/x" {
		t.Fatalf("link %q %v", url, err)
	}
	if url, err := vt.HyperlinkAt(6, 1); err != nil || url != "" {
		t.Fatalf("no link %q %v", url, err)
	}
	if on, err := vt.MouseTracking(); err != nil || on {
		t.Fatalf("tracking %v %v", on, err)
	}
	if err := vt.Write([]byte("\x1b[?1000h\x1b[?1006h")); err != nil {
		t.Fatal(err)
	}
	if on, err := vt.MouseTracking(); err != nil || !on {
		t.Fatalf("tracking %v %v", on, err)
	}
	b, err := vt.EncodeMouse(MouseReport{Action: MousePress, Button: 1, X: 20, Y: 24, Width: 160, Height: 64, CellWidth: 8, CellHeight: 16})
	if err != nil || string(b) != "\x1b[<0;3;2M" {
		t.Fatalf("report %q %v", b, err)
	}
}
