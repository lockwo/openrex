package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"syscall"

	"github.com/lockwo/openrex/internal/apitypes"
	"github.com/lockwo/openrex/internal/input"
	"github.com/lockwo/openrex/internal/rextypes/event"
	rterminal "github.com/lockwo/openrex/internal/rextypes/terminal"
	"github.com/lockwo/openrex/internal/server/ghosttyvt"
)

type rexBlockRef struct {
	SessionID string `json:"session_id"`
	BlockID   string `json:"block_id"`
}

func (s *Server) rexBlock(ref rexBlockRef, defaultFocus bool) (*terminal, block, string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, block{}, "", unavailable
	}
	if ref.SessionID == "" || ref.BlockID == "" && !defaultFocus {
		return nil, block{}, "", &fault{400, "session_id and block_id are required"}
	}
	i := s.tree.findSession(ref.SessionID)
	if i < 0 {
		return nil, block{}, "", noSession
	}
	se := &s.tree.Sessions[i]
	if ref.BlockID == "" {
		if j := se.activeWindow(); j >= 0 {
			ref.BlockID = se.Windows[j].focusedBlock()
		}
	}
	b, window, ok := s.blockRecordLocked(se.ID, ref.BlockID)
	if !ok {
		return nil, block{}, "", noBlock
	}
	// Detached blocks keep running and answer calls. Their window is empty.
	t := s.live[b.ID]
	if t == nil {
		return nil, block{}, "", &fault{409, fmt.Sprintf("block %s was not made by %s", b.ID, terminalCreator)}
	}
	return t, b, window, nil
}

// BlockEventInput names block.event's input in decoding errors.
type BlockEventInput struct {
	SessionID apitypes.SessionID `json:"session_id"`
	BlockID   apitypes.BlockID   `json:"block_id"`
	Event     event.Event        `json:"event"`
}

func (s *Server) rexTerminalCall(ctx context.Context, name string, raw json.RawMessage) (any, bool, error) {
	switch name {
	case "target.resolve":
		v, err := s.rexResolve(raw)
		return v, true, err
	case "block.close":
		v, err := s.rexClose(callerOf(ctx, ""), raw)
		return v, true, err
	case "session.describe_block":
		v, err := s.rexDescribeBlock(raw)
		return v, true, err
	case "block.method":
		var p struct {
			rexBlockRef
			Method string          `json:"method"`
			Args   json.RawMessage `json:"args"`
		}
		if err := rexDecode(raw, &p); err != nil {
			return nil, true, err
		}
		t, _, _, err := s.rexBlock(p.rexBlockRef, false)
		if err != nil {
			return nil, true, err
		}
		v, err := t.rexMethod(ctx, p.Method, p.Args)
		return v, true, err
	case "block.event":
		var p BlockEventInput
		if err := rexNetapiStruct(name, raw, &p); err != nil {
			return nil, true, err
		}
		ref := rexBlockRef{rexShownID("session", p.SessionID.String()), rexShownID("block", p.BlockID.String())}
		s.mu.RLock()
		_, _, found := s.blockRecordLocked(ref.SessionID, ref.BlockID)
		missing := s.tree.findSession(ref.SessionID) < 0
		s.mu.RUnlock()
		switch {
		case missing:
			return nil, true, &sessionError{"session " + ref.SessionID + " not found"}
		case !found:
			return nil, true, &fault{404, "block not found: " + ref.BlockID}
		case p.Event.Type == "":
			return nil, true, &fault{400, "event is required"}
		}
		t, _, _, err := s.rexBlock(ref, false)
		if err != nil {
			// Blocks other than terminals take no input events.
			return struct{}{}, true, nil
		}
		switch p.Event.Type {
		case "key":
			var k input.KeyEvent
			if err = rexEventPayload("key", "input.KeyEvent", p.Event.Payload, &k); err == nil {
				t.clearSelection()
				// A key for a program that ended is dropped quietly.
				if err = t.rexSendKey(&k); err == errEndedWrite {
					err = nil
				}
			}
		case "mouse":
			err = t.rexMouse(p.Event.Payload)
		case "paste":
			var v PasteEvent
			if err = rexEventPayload("paste", "input.PasteEvent", p.Event.Payload, &v); err == nil && v.Text != "" {
				t.clearSelection()
				err = t.rexPaste(v.Text)
			}
		case "wheel":
			err = t.rexWheel(p.Event.Payload)
		case "focus":
			var v FocusEvent
			if err = rexEventPayload("focus", "event.FocusEvent", p.Event.Payload, &v); err == nil {
				err = t.rexFocus(v.Action == focusOut)
			}
		default:
			err = &fault{400, fmt.Sprintf("event type %q is not supported by this server", p.Event.Type)}
		}
		return struct{}{}, true, err
	case "client.key":
		var p struct {
			rexBlockRef
			Key *input.KeyEvent `json:"key"`
		}
		if err := rexDecode(raw, &p); err != nil {
			return nil, true, err
		}
		t, _, _, err := s.rexBlock(p.rexBlockRef, true)
		if err == nil && p.Key != nil {
			if err = t.rexSendKey(p.Key); err == errEndedWrite {
				err = nil
			}
		}
		// handled refers to a client key binding, not delivery to the PTY.
		return map[string]bool{"handled": false}, true, err
	default:
		return nil, false, nil
	}
}

// errEndedWrite is what writing to a terminal whose program ended returns
// after the first write: the terminal is closed.
var errEndedWrite = &codedFault{500, "internal", "writing to terminal: input/output error"}

// rexSend writes text to the terminal's program. Like Rex, once the program
// has ended the first write still succeeds and later ones fail.
func (t *terminal) rexSend(text string) error {
	err := t.send([]byte(text))
	if errors.Is(err, io.ErrClosedPipe) {
		t.mu.Lock()
		n := t.writesAfterEnd
		t.writesAfterEnd++
		t.mu.Unlock()
		if n == 0 {
			return nil
		}
		return errEndedWrite
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		// An earlier write failed, as Rex's writer reports it.
		return &codedFault{500, "internal", "writing to terminal: " + errno.Error()}
	}
	if err != nil {
		return &fault{409, "terminal input: " + err.Error()}
	}
	return nil
}

// rexNoArgs are the argument types of the terminal methods that take none.
var rexNoArgs = map[string]any{
	"clear": &rterminal.ClearReq{}, "reset": &rterminal.ResetReq{}, "modes": &rterminal.ModesReq{}, "input_mode": &rterminal.InputModeReq{},
	"ports": &rterminal.PortsReq{}, "program_status": &rterminal.ProgramStatusReq{}, "program_resume_records": &rterminal.ProgramResumeRecordsReq{},
	"pwd": &rterminal.PwdReq{}, "title": &rterminal.TitleReq{}, "process": &rterminal.ProcessReq{},
}

func (t *terminal) rexMethod(ctx context.Context, method string, args json.RawMessage) (any, error) {
	switch method {
	case "clipboard_read":
		return t.rexClipboardRead(args)
	case "size", "resize":
		return t.rexSize(ctx, method, args)
	case "write":
		var p rterminal.WriteReq
		if err := rexBlockArgs(terminalCreator, method, args, &p); err != nil {
			return nil, err
		}
		return map[string]int{"bytes_written": len(p.Data)}, t.rexSend(p.Data)
	case "format":
		return t.rexFormat(args)
	case "blob_read":
		return t.rexBlobRead(args)
	case "openrex.output":
		// OpenRex's capture --raw and explicit-size replay read the
		// retained output bytes. Rex lists no such method.
		var p struct {
			Offset int64 `json:"offset"`
		}
		if err := rexDecode(args, &p); err != nil {
			return nil, err
		}
		if p.Offset < 0 {
			return nil, &fault{400, "offset must be a nonnegative byte position"}
		}
		return t.output(ctx, p.Offset, false)
	case "pwd", "title", "process":
		if err := rexBlockArgs(terminalCreator, method, args, rexNoArgs[method]); err != nil {
			return nil, err
		}
		if method == "process" {
			return t.rexProcess(), nil
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		if method == "pwd" {
			out := struct {
				PWD   string `json:"pwd,omitempty"`
				Owner any    `json:"owner,omitempty"`
			}{PWD: t.titles.pwd}
			if t.titles.pwd != "" {
				out.Owner = t.titles.pwdOwner
			}
			return out, nil
		}
		return titleEvent{Title: t.titles.title, Owner: t.titles.titleOwner}, nil
	case "clear", "reset", "modes", "input_mode", "ports", "program_status", "program_resume_records":
		if err := rexBlockArgs(terminalCreator, method, args, rexNoArgs[method]); err != nil {
			return nil, err
		}
		switch method {
		case "clear":
			return t.rexClear()
		case "reset":
			return t.rexReset()
		case "modes":
			return t.rexModes()
		case "input_mode":
			echo, canonical, signals, err := inputMode(t.dev)
			if err != nil {
				return nil, err
			}
			return struct {
				Echo      bool `json:"echo"`
				Canonical bool `json:"canonical"`
				Signals   bool `json:"signals"`
			}{echo, canonical, signals}, nil
		case "ports":
			return t.rexPorts(), nil
		case "program_status":
			return t.rexProgramStatus(), nil
		default:
			return t.rexResumeRecords(), nil
		}
	case "list_dir":
		return t.rexListDir(args)
	case "set_theme":
		return t.rexSetTheme(ctx, args)
	default:
		return nil, &fault{404, "unsupported terminal method: " + method}
	}
}

// PasteEvent is a block.event paste payload, named as Rex's decoding
// errors name it.
type PasteEvent struct {
	Text string `json:"text"`
}

// FocusEvent is a block.event focus payload: whether the block gained or
// lost focus. Left out, the action is in.
type FocusEvent struct {
	Action focusAction `json:"action"`
}

// focusAction is a focus event's action, in, or out, as Rex numbers them.
type focusAction int

const focusOut focusAction = 1

func (a *focusAction) UnmarshalJSON(b []byte) error {
	n, err := input.DecodeEnum(b, []string{"in", "out"}, "focus action")
	*a = focusAction(n)
	return err
}

// rexFocus tells the terminal whether its block has focus, as Rex does: a
// program that asked for focus reports (mode 1004) hears each change.
func (t *terminal) rexFocus(out bool) error {
	t.mu.Lock()
	if t.unfocused == out {
		t.mu.Unlock()
		return nil
	}
	t.unfocused = out
	if err := t.dataEnsure(); err != nil {
		t.mu.Unlock()
		return err
	}
	on, err := t.data.vt.Mode(1004, false)
	t.mu.Unlock()
	if err != nil || !on {
		return err
	}
	if out {
		return t.rexSend("\x1b[O")
	}
	return t.rexSend("\x1b[I")
}

// rexWheel scrolls as Rex does. A program that asked for mouse reports
// hears one wheel press for each event that moves, up or down before
// sideways. Otherwise the server's screen scrolls its viewport by the
// vertical delta, rounded to whole rows.
func (t *terminal) rexWheel(raw json.RawMessage) error {
	var e input.WheelEvent
	if err := rexEventPayload("wheel", "input.WheelEvent", raw, &e); err != nil {
		return err
	}
	button := ""
	switch {
	case e.DeltaY > 0:
		button = "five"
	case e.DeltaY < 0:
		button = "four"
	case e.DeltaX > 0:
		button = "seven"
	case e.DeltaX < 0:
		button = "six"
	default:
		return nil
	}
	t.mu.Lock()
	if err := t.dataEnsure(); err != nil {
		t.mu.Unlock()
		return err
	}
	tracking, err := t.data.vt.MouseTracking()
	if err != nil || !tracking {
		if err == nil && e.DeltaY != 0 {
			unit := 1.0
			switch e.DeltaMode {
			case input.WheelPixel:
				_, h := t.data.cell()
				unit = 1 / float64(h)
			case input.WheelPage:
				unit = float64(t.rows)
			}
			if rows := int(math.Round(e.DeltaY * unit)); rows != 0 {
				err = t.data.vt.ScrollViewport(rows)
			}
		}
		t.mu.Unlock()
		return err
	}
	m := MouseEvent{Button: input.MouseButton(button), Mods: e.Mods, X: e.X, Y: e.Y, Pixel: e.Pixel}
	report, err := t.mouseReport(&m)
	t.mu.Unlock()
	if err != nil || len(report) == 0 {
		return err
	}
	return t.rexSend(string(report))
}

// rexEventPayload decodes a block.event payload of the given kind as Rex
// does: a missing or null payload is the zero event.
func rexEventPayload(kind, typeName string, raw json.RawMessage, dst any) error {
	raw = bytes.TrimSpace(raw)
	switch {
	case len(raw) == 0 || string(raw) == "null":
		return nil
	case raw[0] != '{':
		return netapiError("block.event", fmt.Sprintf("decoding %s event payload: json: cannot unmarshal %s into Go value of type %s", kind, jsonKind(raw), typeName))
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return netapiError("block.event", "decoding "+kind+" event payload: "+err.Error())
	}
	return nil
}

// rexModNames are the modifier names Rex's key and mouse events take.
var rexModNames = map[string]uint16{"shift": ghosttyvt.ModShift, "ctrl": ghosttyvt.ModCtrl, "control": ghosttyvt.ModCtrl,
	"alt": ghosttyvt.ModAlt, "option": ghosttyvt.ModAlt, "opt": ghosttyvt.ModAlt, "super": ghosttyvt.ModSuper,
	"cmd": ghosttyvt.ModSuper, "command": ghosttyvt.ModSuper, "caps_lock": ghosttyvt.ModCapsLock, "num_lock": ghosttyvt.ModNumLock}

// rexMods reads modifiers as Rex's events do: names joined by + or comma,
// spaces around a name ignored, and names it doesn't know skipped.
func rexMods(s string) (m uint16) {
	for name := range strings.FieldsFuncSeq(s, func(r rune) bool { return r == '+' || r == ',' }) {
		m |= rexModNames[strings.TrimSpace(name)]
	}
	return m
}

// rexKeyCodes maps Rex's key names to Ghostty's keys. A name it doesn't
// know is an unidentified key, which still types its text.
var rexKeyCodes = func() map[string]int {
	m := make(map[string]int, len(ghosttyvt.KeyNames))
	for i, name := range ghosttyvt.KeyNames {
		m[name] = i
	}
	return m
}()

var rexKeyActions = map[input.Action]int{"": ghosttyvt.KeyPress, "press": ghosttyvt.KeyPress, "release": ghosttyvt.KeyRelease, "repeat": ghosttyvt.KeyRepeat}

// rexSendKey types a key event as Ghostty's key encoder spells it for the
// terminal's current modes and keyboard protocol.
func (t *terminal) rexSendKey(k *input.KeyEvent) error {
	r := ghosttyvt.KeyReport{Action: rexKeyActions[k.Action], Key: rexKeyCodes[string(k.Key)], Mods: rexMods(string(k.Mods)),
		Consumed: rexMods(string(k.ConsumedMods)), Composing: k.Composing, Text: k.Text, Unshifted: uint32(k.UnshiftedCodepoint)}
	t.mu.Lock()
	err := t.dataEnsure()
	var seq []byte
	if err == nil {
		seq, err = t.data.vt.EncodeKey(r)
	}
	t.mu.Unlock()
	if err != nil || len(seq) == 0 {
		return err
	}
	return t.rexSend(string(seq))
}

// rexPaste types pasted text as Ghostty encodes it for the terminal's
// bracketed paste mode.
func (t *terminal) rexPaste(text string) error {
	t.mu.Lock()
	err := t.dataEnsure()
	var enc []byte
	if err == nil {
		enc, err = t.data.vt.EncodePaste(text, t.titles.bracketedPaste)
	}
	t.mu.Unlock()
	if err != nil || len(enc) == 0 {
		return err
	}
	return t.rexSend(string(enc))
}

func (s *Server) rexClose(caller string, raw json.RawMessage) (any, error) {
	var in apitypes.BlockCloseInput
	if err := rexNetapiStruct("block.close", raw, &in); err != nil {
		return nil, err
	}
	p := struct {
		rexBlockRef
		WindowID           string
		KeepLast, Undoable bool
	}{rexBlockRef{rexShownID("session", in.SessionID.String()), in.BlockID.String()}, in.WindowID.String(), in.KeepLast, in.Undoable}
	switch {
	case p.BlockID == "" && p.WindowID == "":
		return nil, &fault{400, "block_id or window_id is required"}
	case p.BlockID != "" && p.WindowID != "":
		return nil, &fault{400, "block_id and window_id are mutually exclusive"}
	}
	s.mu.Lock()
	removed, rev, err := func() ([]*terminal, int64, error) {
		defer s.mu.Unlock()
		if s.closed {
			return nil, 0, unavailable
		}
		i := s.tree.findSession(p.SessionID)
		if i < 0 {
			return nil, 0, &sessionError{"session " + p.SessionID + " not found"}
		}
		se := &s.tree.Sessions[i]
		for j, w := range se.Windows {
			if p.WindowID != "" {
				if p.WindowID != w.ID {
					continue
				}
				p.BlockID = w.focusedBlock()
			}
			for _, b := range w.Blocks {
				if b.ID != p.BlockID {
					continue
				}
				if p.KeepLast && len(w.Blocks) == 1 {
					return nil, 0, &fault{400, "cannot close the last block in window " + w.ID}
				}
				if p.Undoable && s.holdsClosesLocked(caller, se.ID) {
					// The block keeps running, out of every window, until
					// the caller undoes the close or the hold runs out.
					rev, err := s.holdBlockLocked(caller, i, j, b.ID)
					if err == nil {
						s.retirements.Add(1)
					}
					return nil, rev, err
				}
				rev := se.Revision + 1
				terms, err := s.unpublish("blocks", b.ID, recentFocus)
				if err == nil {
					s.retirements.Add(1)
				}
				return terms, rev, err
			}
		}
		// keep_last doesn't apply to detached blocks, which aren't in the view.
		if p.BlockID != "" && se.detachedIndex(p.BlockID) >= 0 {
			rev := se.Revision
			terms, err := s.unpublish("blocks", p.BlockID, recentFocus)
			if err == nil {
				s.retirements.Add(1)
			}
			return terms, rev, err
		}
		if p.WindowID != "" {
			return nil, 0, noWindowID(p.WindowID)
		}
		return nil, 0, &fault{404, "block not found: " + p.BlockID}
	}()
	if err != nil {
		return nil, err
	}
	s.retireRemoved(removed)
	return map[string]any{"block_id": p.BlockID, "revision": rev}, nil
}
