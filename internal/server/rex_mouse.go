package server

import (
	"encoding/json"
	"time"

	"github.com/lockwo/openrex/internal/input"
	"github.com/lockwo/openrex/internal/server/ghosttyvt"
)

// MouseEvent is a block.event mouse payload. As in Rex, unknown fields,
// buttons and modifiers are ignored and a left-out action is a press.
type MouseEvent struct {
	Action  mouseAction       `json:"action"`
	Button  input.MouseButton `json:"button"`
	Buttons map[string]bool   `json:"buttons"`
	Mods    input.Mods        `json:"mods"`
	X       int               `json:"x"`
	Y       int               `json:"y"`
	Pixel   *input.Pixel      `json:"pixel"`
}

// mouseAction is a Ghostty mouse action: press, release or motion, in the
// order Rex numbers them.
type mouseAction int

var mouseActionNames = []string{"press", "release", "motion"}

func (a *mouseAction) UnmarshalJSON(b []byte) error {
	n, err := input.DecodeEnum(b, mouseActionNames, "mouse action")
	*a = mouseAction(n)
	return err
}

var mouseButtons = map[string]int{"left": 1, "right": 2, "middle": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11}

func (e *MouseEvent) mods() uint16 { return rexMods(string(e.Mods)) }

// mouseSelection is where the left button last pressed for a selection.
type mouseSelection struct{ col, row int }

// selectionCopied is the terminal.selection_copied payload.
type selectionCopied struct {
	Text  string `json:"text,omitempty"`
	ID    int64  `json:"id,omitempty"`
	Bytes int    `json:"bytes"`
}

// selectionInline is the most a selection_copied event carries as text.
const selectionInline = 48 << 10

// rexMouse handles a mouse event as Rex does: the left button selects
// text, unless the program asked for mouse reports and shift isn't held,
// and a click on a link reports the link. Any other event is reported to
// the program, if it asked for it.
func (t *terminal) rexMouse(raw json.RawMessage) error {
	var e MouseEvent
	if err := rexEventPayload("mouse", "input.MouseEvent", raw, &e); err != nil {
		return err
	}
	t.mu.Lock()
	if err := t.dataEnsure(); err != nil {
		t.mu.Unlock()
		return err
	}
	handled, err := t.selectWithMouse(&e)
	var report []byte
	if !handled && err == nil {
		report, err = t.mouseReport(&e)
	}
	t.mu.Unlock()
	if err != nil || len(report) == 0 {
		return err
	}
	return t.rexSend(string(report))
}

// selectWithMouse applies e to the selection and reports whether it was
// for the selection. The caller holds t.mu.
func (t *terminal) selectWithMouse(e *MouseEvent) (bool, error) {
	vt, s := t.data.vt, &t.sel
	tracking, err := vt.MouseTracking()
	if err != nil {
		return false, err
	}
	active, err := vt.GestureActive()
	if err != nil {
		return false, err
	}
	if tracking && e.mods()&ghosttyvt.ModShift == 0 && !active {
		return false, nil
	}
	col, row := min(max(e.X, 0), t.cols-1), min(max(e.Y, 0), t.rows-1)
	left := mouseButtons[string(e.Button)] == 1
	switch int(e.Action) {
	case ghosttyvt.MousePress:
		if !left {
			return false, nil
		}
		s.col, s.row = col, row
		return true, t.gesture(ghosttyvt.GesturePress, e, col, row)
	case ghosttyvt.MouseMotion:
		if !active || !e.Buttons["left"] {
			return false, nil
		}
		return true, t.gesture(ghosttyvt.GestureDrag, e, col, row)
	}
	if !left || !active {
		return false, nil
	}
	if col != s.col || row != s.row {
		if err := t.gesture(ghosttyvt.GestureDrag, e, col, row); err != nil {
			return true, err
		}
	}
	if err := t.gesture(ghosttyvt.GestureRelease, e, col, row); err != nil {
		return true, err
	}
	dragged, byUnit, err := vt.GestureState()
	if err != nil {
		return true, err
	}
	if dragged || byUnit {
		text, _, err := vt.SelectedText(formatBlobBytes)
		if err != nil {
			return true, err
		}
		t.reportSelection(text)
		return true, nil
	}
	if err := vt.ClearSelection(); err != nil {
		return true, err
	}
	url, err := vt.HyperlinkAt(col, row)
	if err == nil && url != "" && t.emit != nil {
		t.emit("terminal.url_clicked", map[string]string{"url": url})
	}
	return true, err
}

// gesture applies one selection gesture event at the clamped cell col,row.
// Without the pointer's pixel position, a press or a backward drag is at
// the cell's left edge and a forward drag just inside its right edge, so
// a drag selects whole cells from the pressed one through the pointer's.
func (t *terminal) gesture(kind int, e *MouseEvent, col, row int) error {
	cw, ch := t.data.cell()
	var x, y float64
	if e.Pixel != nil {
		x, y = float64(e.Pixel.X), float64(e.Pixel.Y)
	} else {
		x, y = float64(cw)*float64(e.X)+float64(cw)/2, float64(ch)*float64(e.Y)+float64(ch)/2
		if kind == ghosttyvt.GestureDrag {
			if row > t.sel.row || row == t.sel.row && col >= t.sel.col {
				x = float64(col+1)*float64(cw) - 0.1
			} else {
				x = float64(col) * float64(cw)
			}
		}
	}
	g := ghosttyvt.Geometry{Columns: uint32(t.cols), CellWidth: uint32(cw), ScreenHeight: uint32(t.rows * ch)}
	return t.data.vt.SelectionGesture(kind, col, row, x, y, uint64(time.Now().UnixNano()), g)
}

// reportSelection sends selection_copied with the text, or with the ID
// to read it with blob_read when it is too large for an event. Selecting
// only blank cells sends nothing.
func (t *terminal) reportSelection(text string) {
	if t.emit == nil || text == "" {
		return
	}
	ev := selectionCopied{Bytes: len(text)}
	if b, _ := json.Marshal(text); len(text) <= selectionInline && len(b) <= selectionInline {
		ev.Text = text
	} else {
		ev.ID = t.storeBlob(text)
	}
	t.emit("terminal.selection_copied", ev)
}

// mouseReport encodes e for the program. A press or release reports
// nothing without a button Rex knows, though the encoder still notes its
// cell. The caller holds t.mu.
func (t *terminal) mouseReport(e *MouseEvent) ([]byte, error) {
	button := mouseButtons[string(e.Button)]
	motion := int(e.Action) == ghosttyvt.MouseMotion
	cw, ch := t.data.cell()
	m := ghosttyvt.MouseReport{Action: int(e.Action), Button: button, Mods: e.mods(),
		Width: uint32(t.cols * cw), Height: uint32(t.rows * ch), CellWidth: uint32(cw), CellHeight: uint32(ch)}
	for name, held := range e.Buttons {
		if n := mouseButtons[name]; held && n != 0 {
			m.AnyPressed = true
			// Motion without a named button reports the lowest held one.
			if motion && button == 0 && (m.Button == 0 || n < m.Button) {
				m.Button = n
			}
		}
	}
	if e.Pixel != nil {
		m.X, m.Y = float32(e.Pixel.X), float32(e.Pixel.Y)
	} else {
		m.X, m.Y = float32(cw)*float32(e.X)+float32(cw)/2, float32(ch)*float32(e.Y)+float32(ch)/2
	}
	report, err := t.data.vt.EncodeMouse(m)
	if !motion && button == 0 {
		return nil, err
	}
	return report, err
}

// clearSelection clears the selection, as typing or pasting does.
func (t *terminal) clearSelection() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.data.vt != nil {
		_ = t.data.vt.ClearSelection()
	}
}
