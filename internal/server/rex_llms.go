package server

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/renderer"
	"github.com/yuin/goldmark/util"
)

// rexLLMSTemplate is the reference server's llms.txt, as tools/rexgen
// extracts it, with each section rendered from data replaced by a marker
// line: {{method NAME}}, or {{method NAME ordered}} for a method that runs
// in order on its connection, from the help document's methods;
// {{block_type CREATOR}} from its block types; and {{event NAME}} from
// rex_events.json.
//
//go:embed rex_llms.md
var rexLLMSTemplate string

// rexEvents is the Event Reference's data: each event's name, description,
// whether it is a session event, and a JSON Schema of its payload, in the
// order llms.txt lists them. tools/rexgen extracts it from the reference
// server's llms.txt, the only place Rex describes its events.
//
//go:embed rex_events.json
var rexEvents []byte

// llmsOrdered is the paragraph of a method that runs in order with the
// other ordered methods on its connection.
const llmsOrdered = "This method runs in order with the other ordered methods on its connection. See \"Order of\nRequests\" above.\n\n"

var rexLLMSText = sync.OnceValue(func() string {
	help, err := json.Marshal(RexHelpDocument())
	if err != nil {
		panic("help document: " + err.Error())
	}
	return ExpandLLMS(rexLLMSTemplate, help, rexEvents)
})

// RexLLMSText is the page Rex serves at /llms.txt: the API as Markdown.
func RexLLMSText() string { return rexLLMSText() }

// ExpandLLMS renders the sections a template's markers name, from help,
// a help document with methods and block types, and events, the Event
// Reference's data. Like Rex, it ends the page with one newline.
func ExpandLLMS(template string, help, events []byte) string {
	var doc struct {
		Methods    []json.RawMessage `json:"methods"`
		BlockTypes []json.RawMessage `json:"block_types"`
	}
	_ = json.Unmarshal(help, &doc)
	var eventList []json.RawMessage
	_ = json.Unmarshal(events, &eventList)
	methods := LLMSByName(doc.Methods, "name")
	blockTypes := LLMSByName(doc.BlockTypes, "creator")
	eventsByName := LLMSByName(eventList, "name")
	var b strings.Builder
	for _, line := range strings.SplitAfter(template, "\n") {
		spec, isMarker := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "{{")
		spec, closed := strings.CutSuffix(spec, "}}")
		if !isMarker || !closed {
			b.WriteString(line)
			continue
		}
		kind, name, _ := strings.Cut(spec, " ")
		switch kind {
		case "method":
			name, ordered := strings.CutSuffix(name, " ordered")
			b.WriteString(LLMSMethodSection(methods[name], ordered))
		case "block_type":
			b.WriteString(LLMSBlockTypeSection(blockTypes[name]))
		case "event":
			b.WriteString(LLMSEventSection(eventsByName[name]))
		default:
			b.WriteString(line)
		}
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}

// LLMSByName indexes JSON objects by their string member key.
func LLMSByName(list []json.RawMessage, key string) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(list))
	for _, raw := range list {
		var m map[string]json.RawMessage
		var name string
		if json.Unmarshal(raw, &m) == nil && json.Unmarshal(m[key], &name) == nil {
			out[name] = raw
		}
	}
	return out
}

// RexLLMSHTML is the page Rex serves at /llms.html: llms.txt rendered by
// goldmark with GitHub's extensions and heading IDs, raw HTML in the
// Markdown shown as text, inside a fixed page.
func RexLLMSHTML() string { return rexLLMSHTML() }

var rexLLMSHTML = sync.OnceValue(func() string { return LLMSHTML(RexLLMSText()) })

// LLMSHTML renders llms.txt's Markdown as the llms.html page.
func LLMSHTML(md string) string {
	title := "Rex API"
	for _, line := range strings.Split(md, "\n") {
		if t, ok := strings.CutPrefix(line, "# "); ok {
			title = strings.TrimSpace(t)
			break
		}
	}
	var body bytes.Buffer
	_ = llmsMarkdown.Convert([]byte(md), &body)
	return strings.Replace(llmsPageHead, "{{title}}", htmlEscape(title), 1) + body.String() + "\n</body>\n</html>\n"
}

var llmsMarkdown = goldmark.New(
	goldmark.WithExtensions(extension.GFM),
	goldmark.WithParserOptions(parser.WithAutoHeadingID()),
	goldmark.WithRendererOptions(renderer.WithNodeRenderers(util.Prioritized(escapedHTML{}, 100))),
)

func htmlEscape(s string) string { return string(util.EscapeHTML([]byte(s))) }

// escapedHTML shows raw HTML in the Markdown, such as <uuid>, as text.
type escapedHTML struct{}

func (escapedHTML) RegisterFuncs(r renderer.NodeRendererFuncRegisterer) {
	r.Register(ast.KindRawHTML, func(w util.BufWriter, src []byte, n ast.Node, entering bool) (ast.WalkStatus, error) {
		if entering {
			segs := n.(*ast.RawHTML).Segments
			for i := range segs.Len() {
				s := segs.At(i)
				_, _ = w.Write(util.EscapeHTML(s.Value(src)))
			}
		}
		return ast.WalkSkipChildren, nil
	})
	r.Register(ast.KindHTMLBlock, func(w util.BufWriter, src []byte, n ast.Node, entering bool) (ast.WalkStatus, error) {
		if entering {
			lines := n.Lines()
			for i := range lines.Len() {
				s := lines.At(i)
				_, _ = w.Write(util.EscapeHTML(s.Value(src)))
			}
		}
		return ast.WalkContinue, nil
	})
}

const llmsPageHead = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{title}}</title>
<style>
:root { color-scheme: light dark; }
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
  line-height: 1.55;
  max-width: 56rem;
  margin: 2rem auto;
  padding: 0 1rem;
}
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
code { padding: 0.1em 0.3em; border-radius: 0.25rem; background: rgba(127,127,127,0.15); }
pre { padding: 0.75rem 1rem; border-radius: 0.5rem; overflow-x: auto; background: rgba(127,127,127,0.12); }
pre code { padding: 0; background: transparent; }
h1, h2, h3, h4 { line-height: 1.25; }
h1 { border-bottom: 1px solid rgba(127,127,127,0.3); padding-bottom: 0.3em; }
a { color: #2a7ae2; }
</style>
</head>
<body>
`

// LLMSMethodSection renders one method of the help document as llms.txt
// lists it: its description, arguments, result, notes and examples.
func LLMSMethodSection(raw json.RawMessage, ordered bool) string {
	var m struct {
		Name            string          `json:"name"`
		Description     string          `json:"description"`
		Input           json.RawMessage `json:"input_schema"`
		Output          json.RawMessage `json:"output_schema"`
		RequestExample  string          `json:"request_example"`
		ResponseExample string          `json:"response_example"`
		Notes           []string        `json:"validation_notes"`
	}
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "### `%s`\n\n%s\n\n", m.Name, m.Description)
	if ordered {
		b.WriteString(llmsOrdered)
	}
	seen := map[string]llmsSeen{}
	if len(m.Input) > 0 {
		b.WriteString("Arguments:\n\n" + llmsFields(m.Input, "None.", "arguments", seen) + "\n")
	}
	if len(m.Output) > 0 {
		b.WriteString("Result:\n\n" + llmsFields(m.Output, "An empty object, `{}`.", "result", seen) + "\n")
	}
	writeLLMSNotes(&b, m.Notes)
	for _, ex := range [][2]string{{"Example arguments", m.RequestExample}, {"Example result", m.ResponseExample}} {
		if ex[1] != "" {
			fmt.Fprintf(&b, "%s:\n\n```json\n%s\n```\n\n", ex[0], strings.TrimRight(ex[1], "\n"))
		}
	}
	return b.String()
}

// writeLLMSNotes lists a method's validation notes.
func writeLLMSNotes(b *strings.Builder, notes []string) {
	if len(notes) == 0 {
		return
	}
	b.WriteString("Notes:\n\n")
	for _, n := range notes {
		b.WriteString("- " + n + "\n")
	}
	b.WriteString("\n")
}

// LLMSBlockTypeSection renders one block type of the help document as
// llms.txt lists it: its flavors, then each method's description,
// arguments, result, the actions that call it, and notes.
func LLMSBlockTypeSection(raw json.RawMessage) string {
	var t struct {
		Creator string   `json:"creator"`
		Flavors []string `json:"flavors"`
		Methods []struct {
			Description string `json:"description"`
			Invoke      struct {
				Method string `json:"method"`
			} `json:"invoke"`
			Input   json.RawMessage `json:"args_schema"`
			Output  json.RawMessage `json:"output_schema"`
			Actions []struct {
				Name        string          `json:"name"`
				Title       string          `json:"title"`
				Description string          `json:"description"`
				Args        json.RawMessage `json:"args"`
			} `json:"actions"`
			Notes []string `json:"validation_notes"`
		} `json:"methods"`
	}
	if json.Unmarshal(raw, &t) != nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "## `%s` Block Methods\n\nBlocks made by `%[1]s` provide these methods. Call each one with `session_id`, `block_id`,\nand its own arguments under `args`, as \"Calling Block Methods\" above describes.\n\n", t.Creator)
	if len(t.Flavors) > 0 {
		b.WriteString("This creator makes blocks of these flavors:\n\n")
		for _, f := range t.Flavors {
			b.WriteString("- `" + f + "`\n")
		}
		b.WriteString("\n")
	}
	for _, m := range t.Methods {
		fmt.Fprintf(&b, "### `%s`\n\n%s\n\n", m.Invoke.Method, m.Description)
		seen := map[string]llmsSeen{}
		if len(m.Input) > 0 {
			b.WriteString("Arguments under `args`:\n\n" + llmsFields(m.Input, "None.", "arguments", seen) + "\n")
		}
		if len(m.Output) > 0 {
			b.WriteString("Result:\n\n" + llmsFields(m.Output, "An empty object, `{}`.", "result", seen) + "\n")
		}
		if len(m.Actions) > 0 {
			b.WriteString("Actions that call it:\n\n")
			for _, a := range m.Actions {
				fmt.Fprintf(&b, "- `%s.%s` (%s)", t.Creator, a.Name, a.Title)
				var args bytes.Buffer
				if len(a.Args) > 0 && json.Compact(&args, a.Args) == nil && args.String() != "null" {
					b.WriteString(" with arguments `" + args.String() + "`")
				}
				if a.Description != "" {
					b.WriteString(": " + a.Description)
				}
				b.WriteString("\n")
			}
			b.WriteString("\n")
		}
		writeLLMSNotes(&b, m.Notes)
	}
	return b.String()
}

// LLMSEventSection renders one event of rex_events.json as llms.txt's
// Event Reference lists it: its description and its payload's fields.
func LLMSEventSection(raw json.RawMessage) string {
	var e struct {
		Name          string          `json:"name"`
		Description   string          `json:"description"`
		SessionScoped bool            `json:"session_scoped"`
		Payload       json.RawMessage `json:"payload_schema"`
	}
	if json.Unmarshal(raw, &e) != nil {
		return ""
	}
	desc := e.Description
	if e.SessionScoped {
		desc += " This is a session event."
	}
	return fmt.Sprintf("### `%s`\n\n%s\n\nFields:\n\n%s\n", e.Name, desc, llmsFields(e.Payload, "None.", "fields", map[string]llmsSeen{}))
}

// orderedObject is a JSON object with its members in their order.
type orderedObject struct {
	keys   []string
	values map[string]json.RawMessage
}

func decodeOrdered(raw json.RawMessage) (orderedObject, bool) {
	o := orderedObject{values: map[string]json.RawMessage{}}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return o, false
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return o, false
		}
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			return o, false
		}
		k := t.(string)
		o.keys = append(o.keys, k)
		o.values[k] = v
	}
	return o, true
}

// llmsSeen is an object schema already listed in a method's section:
// the field that listed it and the part, arguments or result, it is in.
type llmsSeen struct{ name, part string }

// llmsFields lists a schema's fields, nested objects indented below their
// field, or says there are none.
func llmsFields(schema json.RawMessage, none, part string, seen map[string]llmsSeen) string {
	var b strings.Builder
	if !writeLLMSFields(&b, schema, "", "", part, seen, map[string]string{}) {
		return none + "\n"
	}
	return b.String()
}

type llmsSchema struct {
	Type                 json.RawMessage   `json:"type"`
	Description          string            `json:"description"`
	Properties           json.RawMessage   `json:"properties"`
	Required             []string          `json:"required"`
	Items                json.RawMessage   `json:"items"`
	AnyOf                []json.RawMessage `json:"anyOf"`
	OneOf                []json.RawMessage `json:"oneOf"`
	Enum                 []any             `json:"enum"`
	MinItems             *int              `json:"minItems"`
	MaxItems             *int              `json:"maxItems"`
	AdditionalProperties json.RawMessage   `json:"additionalProperties"`
	Ref                  string            `json:"$ref"`
	Anchor               string            `json:"$anchor"`
}

// fieldsKey identifies an object schema's fields.
func fieldsKey(s llmsSchema) string {
	var c bytes.Buffer
	if len(s.Properties) == 0 || json.Compact(&c, s.Properties) != nil {
		return ""
	}
	return c.String() + fmt.Sprint(s.Required)
}

// objectOf is the object schema a field's children come from: the field's
// own, its items', or its object alternative's.
func objectOf(raw json.RawMessage) llmsSchema {
	var s llmsSchema
	_ = json.Unmarshal(raw, &s)
	if len(s.Properties) > 0 {
		return s
	}
	if len(s.Items) > 0 {
		return objectOf(s.Items)
	}
	if len(s.AdditionalProperties) > 0 && s.AdditionalProperties[0] == '{' {
		return objectOf(s.AdditionalProperties)
	}
	for _, alt := range append(s.AnyOf, s.OneOf...) {
		if o := objectOf(alt); len(o.Properties) > 0 {
			return o
		}
	}
	return llmsSchema{}
}

// writeLLMSFields lists the fields of schema's object. path names the
// field that holds it, and anchors the fields whose schema a $ref can
// name.
func writeLLMSFields(b *strings.Builder, schema json.RawMessage, indent, path, part string, seen map[string]llmsSeen, anchors map[string]string) bool {
	s := objectOf(schema)
	props, ok := decodeOrdered(s.Properties)
	if !ok || len(props.keys) == 0 {
		return false
	}
	for _, k := range props.keys {
		p := props.values[k]
		var f llmsSchema
		_ = json.Unmarshal(p, &f)
		kind := llmsType(p)
		name := strings.TrimPrefix(path+"."+k, ".")
		if f.Anchor != "" {
			anchors[f.Anchor] = k
		}
		child := objectOf(p)
		key := fieldsKey(child)
		// Rex lists an object of one or two fields again where it
		// repeats, and points back to a larger one.
		if props, ok := decodeOrdered(child.Properties); key != "" && ok && len(props.keys) > 2 {
			key = kind + key
		} else {
			key = ""
		}
		recursive, repeated := "", ""
		if target, ok := strings.CutPrefix(f.Ref, "#"); ok {
			kind, recursive, key = "object", anchors[target], ""
		}
		if key != "" {
			if prev, ok := seen[key]; ok {
				repeated = " It has the same fields as `" + prev.name + "`"
				if prev.part != part {
					repeated += " in the " + prev.part
				}
				repeated += "."
			}
		}
		if recursive != "" {
			kind += ", same fields as `" + recursive + "`"
		}
		if slices.Contains(s.Required, k) {
			kind += ", required"
		}
		desc := f.Description
		if len(f.Enum) > 0 {
			desc = strings.TrimSpace(desc + " One of " + llmsValueList(f.Enum) + ".")
		}
		desc += repeated
		line := fmt.Sprintf("%s- `%s` (%s)", indent, k, kind)
		if desc != "" {
			line += ": " + desc
		}
		b.WriteString(line + "\n")
		if repeated != "" || recursive != "" {
			continue
		}
		if key != "" {
			seen[key] = llmsSeen{name, part}
		}
		writeLLMSFields(b, p, indent+"  ", name, part, seen, anchors)
	}
	return true
}

// llmsValueList words enum values: "`a`", "`a` or `b`", "`a`, `b`, or `c`".
func llmsValueList(values []any) string {
	words := make([]string, len(values))
	for i, v := range values {
		words[i] = fmt.Sprintf("`%v`", v)
	}
	switch len(words) {
	case 1:
		return words[0]
	case 2:
		return words[0] + " or " + words[1]
	}
	return strings.Join(words[:len(words)-1], ", ") + ", or " + words[len(words)-1]
}

// llmsType words a schema's type: "string or null", "array of 4 numbers",
// "map of string to object".
func llmsType(schema json.RawMessage) string {
	var s llmsSchema
	_ = json.Unmarshal(schema, &s)
	if alts := append(s.AnyOf, s.OneOf...); len(alts) > 0 {
		words := make([]string, len(alts))
		for i, a := range alts {
			words[i] = llmsType(a)
		}
		return strings.Join(words, " or ")
	}
	var types []string
	var one string
	if json.Unmarshal(s.Type, &one) == nil {
		types = []string{one}
	} else if json.Unmarshal(s.Type, &types) != nil || len(types) == 0 {
		return "any"
	}
	null := false
	var parts []string
	for _, t := range types {
		switch t {
		case "null":
			null = true
			continue
		case "array":
			item := "any"
			if len(s.Items) > 0 {
				item = llmsType(s.Items)
			}
			t = "array of " + llmsPlural(item)
			if s.MinItems != nil && s.MaxItems != nil && *s.MinItems == *s.MaxItems {
				t = fmt.Sprintf("array of %d %s", *s.MinItems, llmsPlural(item))
			}
		case "object":
			if len(s.Properties) == 0 && len(s.AdditionalProperties) > 0 && s.AdditionalProperties[0] == '{' {
				t = "map of string to " + llmsType(s.AdditionalProperties)
			}
		}
		parts = append(parts, t)
	}
	out := strings.Join(parts, " or ")
	if null {
		if out == "" {
			return "null"
		}
		if strings.Contains(out, " or ") {
			out += ","
		}
		out += " or null"
	}
	return out
}

// llmsPlural makes each type of an item type plural: "strings or nulls".
func llmsPlural(t string) string {
	if rest, ok := strings.CutPrefix(t, "array "); ok {
		if r, ok := strings.CutSuffix(rest, " or null"); ok && !strings.HasSuffix(r, ",") {
			rest = r + " or nulls"
		}
		return "arrays " + rest
	}
	words := strings.Split(t, " or ")
	for i, w := range words {
		if !strings.HasPrefix(w, "array") && !strings.HasSuffix(w, ",") {
			words[i] = w + "s"
		} else if strings.HasSuffix(w, ",") {
			words[i] = strings.TrimSuffix(w, ",") + "s,"
		}
	}
	return strings.Join(words, " or ")
}
