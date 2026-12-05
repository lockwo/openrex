// Package terminalfmt renders retained PTY output without executing it or
// sending emulator-generated device replies to the live terminal.
package terminalfmt

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	uv "github.com/charmbracelet/ultraviolet"
	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/vt"
)

type Options struct {
	Columns, Rows int
	Scrollback    bool // Include retained lines above the viewport.
	Styled        bool // Return VT instead of plain text.
	Padded        bool // Preserve the full rectangular viewport for CLI output.
	KeepSpaces    bool // Distinguish explicitly printed spaces from empty cells.
	KeepRows      bool // Retain blank viewport rows (untrimmed VT).
}

// The emulator treats a printed space and an untouched cell as identical.
// Native untrimmed captures distinguish them. Substitute an unused, one-cell
// glyph during replay, never inside an escape sequence or control string.
func markSpaces(data []byte) ([]byte, string, error) {
	if !bytes.ContainsRune(data, ' ') {
		return data, "", nil
	}
	mark := '\ue000'
	if bytes.ContainsRune(data, mark) {
		var used [100]uint64 // BMP private-use area: 6400 one-cell glyphs.
		for _, r := range string(data) {
			if i := r - '\ue000'; i >= 0 && i < 6400 {
				used[i/64] |= 1 << (i % 64)
			}
		}
		for ; mark <= '\uf8ff'; mark++ {
			i := mark - '\ue000'
			if used[i/64]&(1<<(i%64)) == 0 {
				break
			}
		}
		if mark > '\uf8ff' {
			return nil, "", fmt.Errorf("cannot preserve printed spaces: all private cell markers are present")
		}
	}
	token := string(mark)
	var state byte
	var out bytes.Buffer
	last := 0
	for i := 0; i < len(data); {
		seq, width, n, next := ansi.DecodeSequence(data[i:], state, nil)
		if width > 0 && seq[0] == ' ' {
			out.Write(data[last:i])
			out.WriteString(token)
			last = i + 1
		}
		state = next
		i += n
	}
	if last == 0 {
		return data, "", nil
	}
	out.Write(data[last:])
	return out.Bytes(), token, nil
}

func Render(data []byte, o Options) (string, error) {
	const maxCells = 256 << 10
	if o.Columns < 1 || o.Rows < 1 || o.Columns > 2000 || o.Rows > 2000 || o.Columns*o.Rows > maxCells {
		return "", fmt.Errorf("screen too large or invalid (%dx%d)", o.Columns, o.Rows)
	}
	var marker string
	if o.KeepSpaces {
		var err error
		data, marker, err = markSpaces(data)
		if err != nil {
			return "", err
		}
	}
	e := vt.NewEmulator(o.Columns, o.Rows)
	defer e.Close()
	// A DSR or color query writes a reply synchronously during replay.
	// Consume and discard those replies, never send them back to the child.
	go io.Copy(io.Discard, e)
	lines := 1
	if o.Scrollback {
		lines = min(10000, maxCells/o.Columns)
	}
	e.SetScrollbackSize(lines)
	// These CSI counts are not constrained by screen dimensions. Limit the
	// expanded work, including repeated small commands, as well as input size.
	budget := 4 << 20
	checkCount := func(params ansi.Params) bool {
		n, _, _ := params.Param(0, 1)
		if n < 0 || n > budget {
			budget = -1
			return true // Do not pass an excessive count to the emulator.
		}
		budget -= n
		return false
	}
	for _, cmd := range []byte{'b', 'I', 'Z'} {
		e.RegisterCsiHandler(int(cmd), checkCount)
	}
	if _, err := e.Write(data); err != nil {
		return "", err
	}
	if budget < 0 {
		return "", fmt.Errorf("terminal replay exceeds the expanded operation limit")
	}
	sep := "\n"
	if o.Styled {
		sep = "\r\n"
	}
	var out strings.Builder
	pending := 0
	appendLine := func(row uv.Line) error {
		var text string
		switch {
		case o.Styled:
			// The VT writer renders the entire row, including untouched cells.
			// Drop default padding before translating marked, printed spaces.
			for len(row) > 0 && row[len(row)-1].Equal(&uv.EmptyCell) {
				row = row[:len(row)-1]
			}
			text = row.Render()
		case o.Padded:
			var line strings.Builder
			for _, c := range row {
				line.WriteString(c.Content)
			}
			text = line.String()
		default:
			text = strings.TrimRight(row.String(), " ")
		}
		if marker != "" {
			text = strings.ReplaceAll(text, marker, " ")
		}
		// Exclude unoccupied trailing rows but preserve leading and interior blanks.
		if text != "" || o.Padded || o.KeepRows {
			if out.Len()+len(text)+pending*len(sep) > 4<<20 {
				return fmt.Errorf("rendered terminal output exceeds 4 MiB")
			}
			for range pending {
				out.WriteString(sep)
			}
			out.WriteString(text)
			pending = 0
		}
		pending++
		return nil
	}
	if o.Scrollback && !e.IsAltScreen() {
		for y := range e.ScrollbackLen() {
			if err := appendLine(e.Scrollback().Line(y)); err != nil {
				return "", err
			}
		}
	}
	row := make(uv.Line, o.Columns)
	for y := range o.Rows {
		for x := range row {
			row[x] = *e.CellAt(x, y)
		}
		if err := appendLine(row); err != nil {
			return "", err
		}
	}
	return out.String(), nil
}
