package transport

import (
	"bytes"
	"encoding/json"
	"sort"
)

// keyOrder is the order Rex's CLI writes the members of request payloads
// in, the field order of its request types, merged into one list: members
// that appear together in a payload appear here in that payload's order.
// Members it does not name keep their order, after those it does.
var keyOrder = []string{
	"block", "data", "event_scope", "flavor", "format", "kinds", "on_completion", "options", "queries", "scope",
	"server_actions", "session", "session_id", "anchor_id", "direction", "key", "block_id", "method", "args",
	"mods", "consumed_mods", "shell", "command", "login", "exit", "side", "ratio", "text", "trim", "unwrap",
	"max_bytes", "unshifted_codepoint", "composing", "action", "window_id", "label", "initial_windows",
	"window_label", "layout", "focus", "zoom",
}

var keyRank = func() map[string]int {
	m := make(map[string]int, len(keyOrder))
	for i, k := range keyOrder {
		m[k] = i
	}
	return m
}()

// marshalOrdered encodes v with the members of its objects in Rex's order.
func marshalOrdered(v any) (json.RawMessage, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := reorder(&out, b); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

type member struct {
	key   string
	value json.RawMessage
}

func reorder(out *bytes.Buffer, raw []byte) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' && raw[0] != '[' {
		out.Write(raw)
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if raw[0] == '[' {
		var items []json.RawMessage
		if err := dec.Decode(&items); err != nil {
			return err
		}
		out.WriteByte('[')
		for i, item := range items {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := reorder(out, item); err != nil {
				return err
			}
		}
		out.WriteByte(']')
		return nil
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	var members []member
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return err
		}
		members = append(members, member{t.(string), value})
	}
	rank := func(k string) int {
		if r, ok := keyRank[k]; ok {
			return r
		}
		return len(keyOrder)
	}
	sort.SliceStable(members, func(i, j int) bool { return rank(members[i].key) < rank(members[j].key) })
	out.WriteByte('{')
	for i, m := range members {
		if i > 0 {
			out.WriteByte(',')
		}
		k, _ := json.Marshal(m.key)
		out.Write(k)
		out.WriteByte(':')
		// A host record goes out with its members in the record's own
		// order, as Rex's CLI sends the records it reads and edits.
		if m.key == "host" {
			out.Write(m.value)
		} else if err := reorder(out, m.value); err != nil {
			return err
		}
	}
	out.WriteByte('}')
	return nil
}
