package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"

	"github.com/lockwo/openrex/internal/apitypes"
	"github.com/lockwo/openrex/internal/config"
	"github.com/lockwo/openrex/internal/input"
	"github.com/lockwo/openrex/internal/server/ghosttyvt"
)

// keyEvent is client.key's key, with Rex's defaults filled in.
type keyEvent struct {
	Action        string `json:"action"`
	Composing     bool   `json:"composing"`
	ConsumedMods  string `json:"consumed_mods"`
	Key           string `json:"key"`
	Mods          string `json:"mods"`
	Text          string `json:"text"`
	UnshiftedCode int    `json:"unshifted_codepoint"`
}

var keyNames = map[string]string{"escape": "esc", "enter": "enter", "tab": "tab", "space": "space", "backspace": "backspace",
	"delete": "delete", "insert": "insert", "home": "home", "end": "end", "page_up": "pageup", "page_down": "pagedown",
	"arrow_left": "left", "arrow_right": "right", "arrow_up": "up", "arrow_down": "down", "minus": "-", "equal": "=",
	"bracket_left": "[", "bracket_right": "]", "backslash": "\\", "semicolon": ";", "quote": "'", "backquote": "`",
	"comma": ",", "period": ".", "slash": "/"}

// spellings names a key event both ways bindings write keys: by what the key
// types without shift, such as ctrl+g, and by position, such as ctrl+[KeyG].
func (k keyEvent) spellings() (layout, physical string) {
	mods := rexMods(k.Mods)
	var prefix strings.Builder
	for _, m := range []struct {
		bit  uint16
		name string
	}{{ghosttyvt.ModCtrl, "ctrl"}, {ghosttyvt.ModAlt, "alt"}, {ghosttyvt.ModShift, "shift"}, {ghosttyvt.ModSuper, "cmd"}} {
		if mods&m.bit != 0 {
			prefix.WriteString(m.name + "+")
		}
	}
	name := ""
	if k.UnshiftedCode > 0 {
		if n, err := config.ParseKey(string(unicode.ToLower(rune(k.UnshiftedCode)))); err == nil {
			name = n
		}
	}
	if name == "" {
		switch {
		case strings.HasPrefix(k.Key, "key_"):
			name = strings.TrimPrefix(k.Key, "key_")
		case strings.HasPrefix(k.Key, "digit_"):
			name = strings.TrimPrefix(k.Key, "digit_")
		default:
			name = keyNames[k.Key]
			if name == "" && len(k.Key) > 1 && k.Key[0] == 'f' {
				name = k.Key
			}
		}
	}
	var code strings.Builder
	for _, part := range strings.Split(k.Key, "_") {
		if part != "" {
			code.WriteString(strings.ToUpper(part[:1]) + part[1:])
		}
	}
	if name != "" {
		layout = prefix.String() + name
	}
	return layout, prefix.String() + "[" + code.String() + "]"
}

// keyTarget checks client.key's session exists and holds its block.
func (s *Server) keyTarget(session, block string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	i := s.tree.findSession(session)
	if i < 0 {
		return &sessionError{"session " + session + " not found"}
	}
	if block == "" || s.tree.blockSession(block) == i {
		return nil
	}
	return &fault{404, "block not found: " + block}
}

// rexClientKey answers client.key: Lua functions bound to the key in the
// caller's scripts, then in the configuration file, get the first chance at
// it. A key none of them takes goes to the block.
func (s *Server) rexClientKey(ctx context.Context, caller string, raw json.RawMessage) (any, error) {
	// Rex decodes into an unnamed struct, which its errors print.
	var p struct {
		SessionID apitypes.SessionID `json:"session_id"`
		Key       *input.KeyEvent    `json:"key"`
		BlockID   apitypes.BlockID   `json:"block_id"`
		Prefix    []string           `json:"prefix"`
	}
	if raw = bytes.TrimSpace(raw); len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, &fault{400, "client key request: decoding client.key input: " + err.Error()}
		}
	}
	session, block := p.SessionID.String(), p.BlockID.String()
	switch {
	case session == "":
		return nil, &fault{400, "client key request: session_id is required"}
	case p.Key == nil:
		return nil, &fault{400, "client key request: key is required"}
	}
	var prefix []string
	for i, k := range p.Prefix {
		c, err := config.ParseKey(k)
		if err != nil {
			return nil, &fault{400, fmt.Sprintf("client key request: prefix[%d] %q: %s", i, k, err)}
		}
		prefix = append(prefix, c)
	}
	if err := s.keyTarget(session, block); err != nil {
		return nil, err
	}
	in := p.Key
	if in.Action == "" {
		in.Action = "press"
	}
	key := keyEvent{Action: string(in.Action), Composing: in.Composing, ConsumedMods: string(in.ConsumedMods), Key: string(in.Key), Mods: string(in.Mods), Text: in.Text, UnshiftedCode: int(in.UnshiftedCodepoint)}
	if block == "" {
		block = s.focusedBlock(session)
	}
	if key.Action == "press" || key.Action == "repeat" {
		layout, physical := key.spellings()
		spellings := []string{physical}
		if layout != "" {
			spellings = []string{layout, physical}
		}
		s.cfg.mu.Lock()
		layers := []*config.State{s.cfg.scripts[caller], s.cfg.good}
		s.cfg.mu.Unlock()
		ev := map[string]any{}
		b, _ := json.Marshal(key)
		_ = json.Unmarshal(b, &ev)
		var payload map[string]any
		_ = json.Unmarshal(b, &payload)
		ev["payload"], ev["keybinding"], ev["physical_keybinding"] = payload, layout, physical
		ev["session_id"], ev["block_id"], ev["source"], ev["type"] = session, block, "input", "key"
		if len(prefix) > 0 {
			list := make([]any, len(prefix))
			for i, k := range prefix {
				list[i] = k
			}
			ev["prefix"] = list
		}
		run := config.Run{Session: session, Block: block, Client: caller, Call: s.luaCall(caller)}
		for i, st := range layers {
			handled, err := st.DispatchKey(ctx, prefix, spellings, ev, run)
			if err != nil {
				where := []string{"the client's scripts", "the configuration file"}[i]
				return nil, coded("internal", "dispatching client key to "+where+": "+err.Error())
			}
			if handled {
				return map[string]bool{"handled": true}, nil
			}
		}
	}
	if block == "" {
		return map[string]bool{"handled": false}, nil
	}
	var keys map[string]json.RawMessage
	_ = json.Unmarshal(raw, &keys)
	rawKey := keys["key"]
	fwd, _ := json.Marshal(map[string]any{"session_id": session, "block_id": block, "key": rawKey})
	// Delivery never fails: a key the block can't take is not handled.
	v, _, err := s.rexTerminalCall(ctx, "client.key", fwd)
	if err != nil {
		return map[string]bool{"handled": false}, nil
	}
	return v, nil
}
