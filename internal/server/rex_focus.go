package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/google/uuid"
)

// Revision 31 ignores unknown keys on focus calls. Keep that tolerance local
// rather than accepting misspelled fields on destructive layout operations.
func rexDecodeFocus(raw json.RawMessage, dst any) error {
	if len(raw) == 0 {
		return nil
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return &fault{400, "Rex request payload must be an object"}
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return &fault{400, "invalid Rex focus request: " + err.Error()}
	}
	return nil
}

func rexOptionalFocusID(kind, id string) (string, error) {
	if id == "" {
		return "", nil
	}
	text, ok := strings.CutPrefix(id, kind+":")
	if !ok {
		return "", &fault{400, fmt.Sprintf("%s ID must start with %q: %q", kind, kind+":", id)}
	}
	u, err := uuid.Parse(text)
	if err != nil {
		return "", &fault{400, "invalid " + kind + " ID UUID: " + err.Error()}
	}
	if u == uuid.Nil {
		return "", nil
	}
	if len(text) == 36 && !strings.ContainsAny(text, "ABCDEF") {
		return id, nil
	}
	return kind + ":" + u.String(), nil
}

func rexFocusID(kind, id string) (string, error) {
	id, err := rexOptionalFocusID(kind, id)
	if err == nil && id == "" {
		err = &fault{400, kind + "_id is required"}
	}
	return id, err
}

func rexFocusWrap(raw json.RawMessage) (bool, error) {
	switch string(raw) {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	default:
		return false, &fault{400, "wrap must be a boolean"}
	}
}

// selectPane runs under the topology lock. Both changing the active window and
// choosing a different block in it belong to one persisted view revision.
func (s *Server) rexChangeFocus(sid string, selectPane func(*session, int) (int, string, error)) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, unavailable
	}
	i := s.tree.findSession(sid)
	if i < 0 {
		return nil, missingSession(sid)
	}
	se := &s.tree.Sessions[i]
	active := se.activeWindow()
	j, bid, err := selectPane(se, active)
	if err != nil {
		return nil, err
	}
	if j != active || bid != se.Windows[j].focusedBlock() {
		next := s.tree.branch(i, -1)
		se = &next.Sessions[i]
		se.ActiveWindow = se.Windows[j].ID
		se.Windows[j].setFocus(bid)
		se.Revision++
		if err := s.save(next); err != nil {
			return nil, err
		}
		s.tree = next
		if j != active {
			s.emitActiveWindowChanged(se)
		}
		s.emitViewChanged(se)
	}
	return map[string]int64{"revision": se.Revision}, nil
}

func (s *Server) rexFocusBlock(raw json.RawMessage) (any, error) {
	sid, keys, err := rexNetapiSession("session.focus_block", raw)
	if err != nil {
		return nil, err
	}
	bid, err := rexInputStringID(keys, "block_id", "block")
	if err != nil {
		return nil, err
	}
	if err := rexSchema(keys, []string{"block_id"}, nil); err != nil {
		return nil, err
	}
	if bid == "" {
		return nil, rexInputRequired("block_id")
	}
	return s.rexChangeFocus(sid, func(se *session, _ int) (int, string, error) {
		for j := range se.Windows {
			for _, b := range se.Windows[j].Blocks {
				if b.ID == bid {
					return j, bid, nil
				}
			}
		}
		return -1, "", notPlaced(bid)
	})
}

// FocusNextPaneInput names session.focus_next_pane's input in decoding
// errors.
type FocusNextPaneInput struct {
	Wrap bool `json:"wrap"`
}

// FocusPreviousPaneInput names session.focus_previous_pane's input in
// decoding errors.
type FocusPreviousPaneInput struct {
	Wrap bool `json:"wrap"`
}

// FocusNextWindowInput names session.focus_next_window's input in decoding
// errors.
type FocusNextWindowInput struct {
	Wrap bool `json:"wrap"`
}

// FocusPreviousWindowInput names session.focus_previous_window's input in
// decoding errors.
type FocusPreviousWindowInput struct {
	Wrap bool `json:"wrap"`
}

// FocusDirectionInput names session.focus_direction's input in decoding
// errors.
type FocusDirectionInput struct {
	Wrap bool `json:"wrap"`
}

func (s *Server) rexNavigate(sid string, wrap bool, choose func(*window, bool) string) (any, error) {
	return s.rexChangeFocus(sid, func(se *session, active int) (int, string, error) {
		if active < 0 {
			return -1, "", &fault{409, "session has no windows"}
		}
		return active, choose(&se.Windows[active], wrap), nil
	})
}

func (s *Server) rexFocusNextPane(raw json.RawMessage) (any, error) {
	return s.rexStepPane("session.focus_next_pane", raw, 1)
}

func (s *Server) rexFocusPreviousPane(raw json.RawMessage) (any, error) {
	return s.rexStepPane("session.focus_previous_pane", raw, -1)
}

func (s *Server) rexStepPane(method string, raw json.RawMessage, step int) (any, error) {
	sid, keys, err := rexNetapiSession(method, raw)
	if err != nil {
		return nil, err
	}
	var wrap bool
	if step > 0 {
		var p FocusNextPaneInput
		if err := rexInputDecode(raw, &p); err != nil {
			return nil, err
		}
		wrap = p.Wrap
	} else {
		var p FocusPreviousPaneInput
		if err := rexInputDecode(raw, &p); err != nil {
			return nil, err
		}
		wrap = p.Wrap
	}
	if err := rexSchema(keys, nil, map[string]string{"wrap": "boolean"}); err != nil {
		return nil, err
	}
	return s.rexNavigate(sid, wrap, func(w *window, wrap bool) string {
		id := w.focusedBlock()
		// Layout order: the tiled layout, then each visible floating
		// layer from back to front.
		order := w.visibleBlocks()
		i := slices.Index(order, id) + step
		n := len(order)
		if i < 0 || i >= n {
			if !wrap {
				return id
			}
			i = (i + n) % n
		}
		return order[i]
	})
}

func (s *Server) rexFocusDirection(raw json.RawMessage) (any, error) {
	sid, keys, err := rexNetapiSession("session.focus_direction", raw)
	if err != nil {
		return nil, err
	}
	var p FocusDirectionInput
	if err := rexInputDecode(raw, &p); err != nil {
		return nil, err
	}
	direction, err := rexInputString(keys, "direction")
	if err != nil {
		return nil, err
	}
	if err := rexSchema(keys, []string{"direction"}, map[string]string{"wrap": "boolean"}); err != nil {
		return nil, err
	}
	axis, forward := 0, false
	switch direction {
	case "left":
	case "right":
		forward = true
	case "up":
		axis = 1
	case "down":
		axis, forward = 1, true
	default:
		return nil, &fault{400, fmt.Sprintf("decoding input: unknown direction %q", direction)}
	}
	return s.rexNavigate(sid, p.Wrap, func(w *window, wrap bool) string {
		return w.directionalFocus(axis, forward, wrap)
	})
}

func (p *pane) rexSplitRects(rect rexRect) (rexRect, rexRect) {
	axis := 0
	if p.Direction == "below" {
		axis = 1
	}
	ratio := p.Ratio
	if ratio == 0 {
		ratio = 0.5
	}
	a, b := rect, rect
	a[axis+2] *= ratio
	b[axis] += a[axis+2]
	b[axis+2] -= a[axis+2]
	return a, b
}

func (p *pane) visitRects(rect rexRect, visit func(string, rexRect) bool) bool {
	if p.BlockID != "" {
		return visit(p.BlockID, rect)
	}
	a, b := p.rexSplitRects(rect)
	return p.First.visitRects(a, visit) && p.Second.visitRects(b, visit)
}

// directionalFocus searches every visible pane of the window by where it
// appears on screen. Later layers, in front, win equal distances.
func (w *window) directionalFocus(axis int, forward, wrap bool) string {
	id := w.focusedBlock()
	var origin rexRect
	w.visitPanes(func(bid string, r rexRect) bool {
		if bid != id {
			return true
		}
		origin = r
		return false
	})
	// Rex measures distance between top-left corners, not centers or shared
	// borders. A candidate must lie entirely beyond the origin on this axis.
	nearest := func() string {
		bestID, bestDist := id, math.Inf(1)
		w.visitPanes(func(bid string, r rexRect) bool {
			if bid == id || forward && r[axis] < origin[axis]+origin[axis+2] || !forward && r[axis]+r[axis+2] > origin[axis] {
				return true
			}
			dx, dy := r[0]-origin[0], r[1]-origin[1]
			if dist := dx*dx + dy*dy; dist <= bestDist {
				bestID, bestDist = bid, dist // Later leaves win equal distances.
			}
			return true
		})
		return bestID
	}
	if best := nearest(); best != id || !wrap {
		return best
	}
	if forward {
		origin[axis]--
	} else {
		origin[axis]++
	}
	return nearest()
}
