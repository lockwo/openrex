package apihistory

import (
	"bytes"
	"encoding/json"
	"strings"
)

// members is a JSON object's members in their original order, each value
// kept as its exact bytes.
type members struct {
	keys   []string
	values []json.RawMessage
}

func (m *members) index(key string) int {
	for i, k := range m.keys {
		if k == key {
			return i
		}
	}
	return -1
}

func (m *members) remove(key string) {
	for i := m.index(key); i >= 0; i = m.index(key) {
		m.keys = append(m.keys[:i], m.keys[i+1:]...)
		m.values = append(m.values[:i], m.values[i+1:]...)
	}
}

// parsePath splits a JSON pointer such as /records/-/env. A "-" token
// stands for every element of an array.
func parsePath(p string) []string {
	tokens := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i, t := range tokens {
		tokens[i] = strings.NewReplacer("~1", "/", "~0", "~").Replace(t)
	}
	return tokens
}

// editAt calls leave on every object that holds the path's last member,
// with that member's name, and returns the payload with what it changed.
// A path through a value of the wrong kind, or a member that is missing,
// leaves the payload as it is.
func editAt(raw json.RawMessage, path []string, leave func(*members, string) error) (json.RawMessage, error) {
	if len(path) == 0 {
		return raw, nil
	}
	trimmed := bytes.TrimSpace(raw)
	if path[0] == "-" {
		if len(trimmed) == 0 || trimmed[0] != '[' {
			return raw, nil
		}
		var items []json.RawMessage
		if json.Unmarshal(trimmed, &items) != nil {
			return raw, nil
		}
		changed := false
		for i, item := range items {
			out, err := editAt(item, path[1:], leave)
			if err != nil {
				return nil, err
			}
			if !bytes.Equal(out, item) {
				items[i], changed = out, true
			}
		}
		if !changed {
			return raw, nil
		}
		var b bytes.Buffer
		b.WriteByte('[')
		for i, item := range items {
			if i > 0 {
				b.WriteByte(',')
			}
			b.Write(item)
		}
		b.WriteByte(']')
		return b.Bytes(), nil
	}
	m, ok := decodeObject(trimmed)
	if !ok {
		return raw, nil
	}
	if len(path) == 1 {
		before := len(m.keys)
		keys := append([]string(nil), m.keys...)
		if err := leave(m, path[0]); err != nil {
			return nil, err
		}
		if len(m.keys) == before && slicesEqual(keys, m.keys) {
			return raw, nil
		}
		return m.encode(), nil
	}
	i := m.index(path[0])
	if i < 0 {
		return raw, nil
	}
	out, err := editAt(m.values[i], path[1:], leave)
	if err != nil {
		return nil, err
	}
	if bytes.Equal(out, m.values[i]) {
		return raw, nil
	}
	m.values[i] = out
	return m.encode(), nil
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func decodeObject(raw []byte) (*members, bool) {
	if len(raw) == 0 || raw[0] != '{' {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	m := &members{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, ok := t.(string)
		if !ok {
			return nil, false
		}
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			return nil, false
		}
		m.keys = append(m.keys, key)
		m.values = append(m.values, v)
	}
	return m, true
}

func (m *members) encode() json.RawMessage {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range m.keys {
		if i > 0 {
			b.WriteByte(',')
		}
		key, _ := json.Marshal(k)
		b.Write(key)
		b.WriteByte(':')
		b.Write(m.values[i])
	}
	b.WriteByte('}')
	return b.Bytes()
}
