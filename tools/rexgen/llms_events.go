package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// llmsEvents reads the events the Event Reference of the reference
// server's llms.txt describes, the only place Rex describes them, into
// rex_events.json: each event's name, description, whether it is a session
// event, and a JSON Schema of its payload that server.LLMSEventSection
// words as llms.txt does. The section lists the events in the order to
// keep.
func llmsEvents(text string) ([]byte, error) {
	_, rest, ok := strings.Cut(text, "\n## Event Reference\n")
	if !ok {
		return nil, fmt.Errorf("llms: no Event Reference")
	}
	section, _, _ := strings.Cut(rest, "\n## ")
	var b bytes.Buffer
	b.WriteString("[")
	for i, ev := range strings.Split(section, "\n### `")[1:] {
		name, body, ok := strings.Cut(ev, "`\n\n")
		if !ok {
			return nil, fmt.Errorf("llms: event %q has no description", name)
		}
		desc, fields, ok := strings.Cut(body, "\n\nFields:\n\n")
		if !ok {
			return nil, fmt.Errorf("llms: event %s has no fields", name)
		}
		desc, session := strings.CutSuffix(desc, " This is a session event.")
		schema, err := llmsPayloadSchema(strings.TrimRight(fields, "\n"))
		if err != nil {
			return nil, fmt.Errorf("llms: event %s: %w", name, err)
		}
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"name":%s,"description":%s,"session_scoped":%t,"payload_schema":`, jsonString(name), jsonString(desc), session)
		schema.write(&b)
		b.WriteString("}")
	}
	b.WriteString("]")
	var out bytes.Buffer
	if err := json.Indent(&out, b.Bytes(), "", "  "); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}

// llmsField is a line of a field list: its depth, name, type, whether it
// is required, and description.
var llmsField = regexp.MustCompile("^((?:  )*)- `([^`]+)` \\(([^)]*)\\)(?:: (.*))?$")

// llmsPayloadSchema is the object schema whose fields llms.txt lists as
// fields, or that has none if fields is "None.".
func llmsPayloadSchema(fields string) (*llmsNode, error) {
	root := &llmsNode{types: []string{"object"}}
	if fields == "None." {
		return root, nil
	}
	// parents[d] is the object that fields at depth d belong to.
	parents := []*llmsNode{root}
	for _, line := range strings.Split(fields, "\n") {
		m := llmsField.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("unreadable field %q", line)
		}
		depth := len(m[1]) / 2
		if depth >= len(parents) || parents[depth] == nil {
			return nil, fmt.Errorf("field %q has no object to belong to", line)
		}
		kind, required := strings.CutSuffix(m[3], ", required")
		node, err := llmsTypeSchema(kind)
		if err != nil {
			return nil, fmt.Errorf("field %q: %w", line, err)
		}
		node.description = m[4]
		parent := parents[depth]
		parent.props = append(parent.props, llmsProp{m[2], node})
		if required {
			parent.required = append(parent.required, m[2])
		}
		parents = append(parents[:depth+1], node.object())
	}
	return root, nil
}

// llmsTypeSchema is the schema of a type as server's llmsType words it.
func llmsTypeSchema(kind string) (*llmsNode, error) {
	kind, null := strings.CutSuffix(kind, " or null")
	n := &llmsNode{}
	switch {
	case kind == "any" && !null:
	case strings.HasPrefix(kind, "array of "):
		words := strings.Split(strings.TrimPrefix(kind, "array of "), " or ")
		for i, w := range words {
			s, ok := strings.CutSuffix(w, "s")
			if !ok || strings.HasPrefix(w, "array") || strings.HasSuffix(w, ",") {
				return nil, fmt.Errorf("unknown item type %q", kind)
			}
			words[i] = s
		}
		items, err := llmsTypeSchema(strings.Join(words, " or "))
		if err != nil {
			return nil, err
		}
		n.types, n.items = []string{"array"}, items
	case strings.HasPrefix(kind, "map of string to "):
		values, err := llmsTypeSchema(strings.TrimPrefix(kind, "map of string to "))
		if err != nil {
			return nil, err
		}
		n.types, n.additional = []string{"object"}, values
	case kind == "string" || kind == "integer" || kind == "number" || kind == "boolean" || kind == "object":
		n.types = []string{kind}
	default:
		return nil, fmt.Errorf("unknown type %q", kind)
	}
	if null {
		n.types = append([]string{"null"}, n.types...)
	}
	return n, nil
}

// llmsNode is a JSON Schema, written with its members in a fixed order.
type llmsNode struct {
	types       []string
	description string
	items       *llmsNode
	additional  *llmsNode
	props       []llmsProp
	required    []string
}

type llmsProp struct {
	name string
	node *llmsNode
}

// object is the object schema a field's own fields belong to: its own, or
// its items' or values'.
func (n *llmsNode) object() *llmsNode {
	switch {
	case n.items != nil:
		return n.items.object()
	case n.additional != nil:
		return n.additional.object()
	case len(n.types) > 0 && n.types[len(n.types)-1] == "object":
		return n
	}
	return nil
}

func (n *llmsNode) write(b *bytes.Buffer) {
	sep := "{"
	member := func(k string) {
		b.WriteString(sep + jsonString(k) + ":")
		sep = ","
	}
	switch len(n.types) {
	case 0:
	case 1:
		member("type")
		b.WriteString(jsonString(n.types[0]))
	default:
		member("type")
		writeStrings(b, n.types)
	}
	if n.description != "" {
		member("description")
		b.WriteString(jsonString(n.description))
	}
	if n.items != nil {
		member("items")
		n.items.write(b)
	}
	if n.additional != nil {
		member("additionalProperties")
		n.additional.write(b)
	}
	if len(n.props) > 0 {
		member("properties")
		for i, p := range n.props {
			b.WriteString(string("{,"[min(i, 1)]) + jsonString(p.name) + ":")
			p.node.write(b)
		}
		b.WriteString("}")
	}
	if len(n.required) > 0 {
		member("required")
		writeStrings(b, n.required)
	}
	if sep == "{" {
		b.WriteString("{")
	}
	b.WriteString("}")
}

// writeStrings writes a JSON array of strings.
func writeStrings(b *bytes.Buffer, list []string) {
	for i, s := range list {
		b.WriteString(string("[,"[min(i, 1)]) + jsonString(s))
	}
	b.WriteString("]")
}

// jsonString encodes s without escaping HTML, as Rex's documents do.
func jsonString(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(b.String(), "\n")
}
