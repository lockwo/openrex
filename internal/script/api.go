package script

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/lockwo/openrex/internal/clicolor"
)

// withSessionID adds session_id after the keys of obj, a JSON object, or
// makes an object of it alone.
func withSessionID(obj json.RawMessage, id string) json.RawMessage {
	v, _ := json.Marshal(id)
	var b bytes.Buffer
	if json.Compact(&b, obj) != nil || b.Len() < 2 {
		return json.RawMessage(`{"session_id":` + string(v) + `}`)
	}
	body := bytes.TrimSuffix(b.Bytes(), []byte("}"))
	if len(bytes.TrimSpace(body)) > 1 {
		body = append(body, ',')
	}
	return json.RawMessage(string(body) + `"session_id":` + string(v) + `}`)
}

func RunAPI(args []string, stdin io.Reader, out, stderr io.Writer) int {
	usage := func() int {
		fmt.Fprintln(stderr, "usage: openrex api list [-q|--json] | describe METHOD [--json] | call METHOD [JSON|@FILE|-]")
		return 2
	}
	fail := func(err error) int { clicolor.Error(stderr, err); return exitCode(err) }
	if len(args) == 0 {
		return usage()
	}
	if args[0] == "ls" {
		args[0] = "list"
	}
	c := newClient()
	c.limited = true
	defer c.close()
	enc := json.NewEncoder(out)
	// Print a link's & as it is, as rex api does.
	enc.SetEscapeHTML(false)
	if args[0] == "call" {
		// -s SESSION selects the session the request attaches to: it fills
		// session_id in ARGS, or checks an id already there.
		var session string
		rest := args[1:]
		for len(rest) > 0 {
			switch {
			case rest[0] == "-s" || rest[0] == "--session":
				if len(rest) < 2 {
					return usage()
				}
				session, rest = rest[1], rest[2:]
			case strings.HasPrefix(rest[0], "--session="):
				session, rest = strings.TrimPrefix(rest[0], "--session="), rest[1:]
			default:
				goto parsed
			}
		}
	parsed:
		args = append([]string{"call"}, rest...)
		if len(args) < 2 || len(args) > 3 {
			return usage()
		}
		var input object
		var payload json.RawMessage
		if len(args) == 3 {
			var src io.Reader = strings.NewReader(args[2])
			switch {
			case args[2] == "-":
				src = stdin
			case strings.HasPrefix(args[2], "@"):
				f, err := os.Open(args[2][1:])
				if err != nil {
					return fail(err)
				}
				defer f.Close()
				src = f
			}
			dec := json.NewDecoder(src)
			if err := dec.Decode(&payload); err != nil || json.Unmarshal(payload, &input) != nil || input == nil || dec.Decode(new(any)) != io.EOF {
				fmt.Fprintln(stderr, "expected one JSON object")
				return 2
			}
		}
		if session != "" {
			r, err := c.resolve("session", session, "")
			if err != nil {
				return fail(err)
			}
			id, _ := r["session_id"].(string)
			if input == nil {
				input = object{}
			}
			if given, ok := input["session_id"]; ok && given != id {
				fmt.Fprintf(stderr, "session_id %v does not match session %s\n", given, session)
				return 2
			} else if !ok {
				input["session_id"] = id
				payload = withSessionID(payload, id)
			}
		}
		// Like Rex's, a call that names a session attaches to it first.
		if sid, _ := input["session_id"].(string); sid != "" && args[1] != "session.attach" {
			if _, err := c.call("session.attach", object{"session_id": sid}); err != nil {
				return fail(err)
			}
		}
		raw, err := c.callRaw(args[1], payload)
		if err != nil {
			return fail(err)
		}
		var b bytes.Buffer
		if err := json.Compact(&b, raw); err != nil {
			return fail(fmt.Errorf("invalid server response: %w", err))
		}
		if writeAPIJSON(out, b.Bytes()) != nil {
			return 1
		}
		return 0
	}
	if args[0] == "list" {
		if len(args) > 2 || len(args) == 2 && args[1] != "-q" && args[1] != "--json" {
			return usage()
		}
	} else if args[0] != "describe" || len(args) < 2 || len(args) > 3 || len(args) == 3 && args[2] != "--json" {
		return usage()
	}
	// Like Rex's, the catalog comes over plain HTTP beside the control
	// connection.
	if err := c.connect(); err != nil {
		return fail(err)
	}
	hctx, cancel := c.limit()
	defer cancel()
	raw, err := c.srv.Help(hctx)
	if err != nil {
		return fail(err)
	}
	var doc struct {
		Methods    []json.RawMessage `json:"methods"`
		BlockTypes []struct {
			Creator string            `json:"creator"`
			Methods []json.RawMessage `json:"methods"`
		} `json:"block_types"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fail(fmt.Errorf("invalid server response: %w", err))
	}
	if args[0] == "list" && len(args) == 2 && args[1] == "--json" {
		// Rex prints the document as the server sent it.
		var b bytes.Buffer
		if err := json.Compact(&b, raw); err != nil {
			return fail(fmt.Errorf("invalid server response: %w", err))
		}
		if writeAPIJSON(out, b.Bytes()) != nil {
			return 1
		}
		return 0
	}
	type entry struct {
		creator string
		raw     json.RawMessage
		method  apiMethod
	}
	var all []entry
	add := func(creator string, list []json.RawMessage) error {
		for _, r := range list {
			var m apiMethod
			if err := json.Unmarshal(r, &m); err != nil || m.Invoke.Method == "" {
				return fmt.Errorf("invalid method in server help")
			}
			all = append(all, entry{creator, r, m})
		}
		return nil
	}
	if err := add("", doc.Methods); err != nil {
		return fail(err)
	}
	for _, b := range doc.BlockTypes {
		if err := add(b.Creator, b.Methods); err != nil {
			return fail(err)
		}
	}
	if args[0] == "describe" {
		for _, e := range all {
			if e.method.Invoke.Method != args[1] {
				continue
			}
			if len(args) == 3 {
				if writeAPIJSON(out, rexEncoded(e.raw)) != nil {
					return 1
				}
				return 0
			}
			if _, err := io.WriteString(out, e.method.text()); err != nil {
				return 1
			}
			return 0
		}
		clicolor.Error(stderr, fmt.Sprintf("API method %q not found. Run openrex api list", args[1]))
		return 3
	}
	if len(args) == 2 {
		for _, e := range all {
			fmt.Fprintln(out, e.method.Invoke.Method)
		}
		return 0
	}
	w := tabwriter.NewWriter(out, 0, 8, 2, ' ', 0)
	fmt.Fprintln(w, "METHOD\tDESCRIPTION")
	blocks := false
	for _, e := range all {
		if e.creator != "" {
			blocks = true
			continue
		}
		fmt.Fprintf(w, "%s\t%s\n", e.method.Invoke.Method, e.method.Description)
	}
	w.Flush()
	if blocks {
		fmt.Fprint(out, "\nBlock methods:\n")
		w = tabwriter.NewWriter(out, 0, 8, 2, ' ', 0)
		fmt.Fprintln(w, "CREATOR\tMETHOD\tDESCRIPTION")
		for _, e := range all {
			if e.creator != "" {
				fmt.Fprintf(w, "%s\t%s\t%s\n", e.creator, e.method.Invoke.Method, e.method.Description)
			}
		}
		w.Flush()
	}
	return 0
}

// apiMethod is one method of the server's help, as api describe prints it.
type apiMethod struct {
	Description string `json:"description"`
	Invoke      struct {
		Method string `json:"method"`
	} `json:"invoke"`
	InputSchema     json.RawMessage `json:"input_schema"`
	ArgsSchema      json.RawMessage `json:"args_schema"`
	OutputSchema    json.RawMessage `json:"output_schema"`
	RequestExample  string          `json:"request_example"`
	ResponseExample string          `json:"response_example"`
	ValidationNotes []string        `json:"validation_notes"`
	Local           bool            `json:"local"`
}

func (m apiMethod) text() string {
	var b strings.Builder
	b.WriteString(m.Description + "\n\nMethod: " + m.Invoke.Method + "\n")
	if m.Local {
		b.WriteString("Local: true\n")
	}
	schema := func(title string, raw json.RawMessage) {
		if len(raw) == 0 || string(raw) == "null" {
			return
		}
		var out bytes.Buffer
		if json.Indent(&out, rexEncoded(raw), "", "  ") != nil {
			return
		}
		b.WriteString("\n" + title + ":\n" + out.String() + "\n")
	}
	input := m.InputSchema
	if len(input) == 0 {
		input = m.ArgsSchema
	}
	schema("Input schema", input)
	schema("Output schema", m.OutputSchema)
	if m.RequestExample != "" {
		b.WriteString("\nRequest example:\n" + strings.TrimRight(m.RequestExample, "\n") + "\n")
	}
	if m.ResponseExample != "" {
		b.WriteString("\nResponse example:\n" + strings.TrimRight(m.ResponseExample, "\n") + "\n")
	}
	if len(m.ValidationNotes) > 0 {
		b.WriteString("\nValidation notes:\n")
		for _, n := range m.ValidationNotes {
			b.WriteString("- " + n + "\n")
		}
	}
	return b.String()
}

// writeAPIJSON writes one compact JSON value and a newline, or, as Rex
// does on a terminal, the value indented by two spaces.
func writeAPIJSON(out io.Writer, compact []byte) error {
	var b bytes.Buffer
	if !clicolor.IsTerminal(out) || json.Indent(&b, compact, "", "  ") != nil {
		b.Reset()
		b.Write(compact)
	}
	b.WriteByte('\n')
	_, err := out.Write(b.Bytes())
	return err
}

// rexEncoded is help JSON as Rex's CLI writes it after decoding it: a
// schema's properties sorted by name, as a map holds them, everything else
// in the server's order, compact and with HTML characters escaped.
func rexEncoded(raw json.RawMessage) []byte {
	var b bytes.Buffer
	if sortProperties(&b, raw, false) != nil {
		return raw
	}
	out, err := json.Marshal(json.RawMessage(b.Bytes()))
	if err != nil {
		return raw
	}
	return out
}

func sortProperties(out *bytes.Buffer, raw []byte, sorted bool) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' && raw[0] != '[' {
		out.Write(raw)
		return nil
	}
	if raw[0] == '[' {
		var items []json.RawMessage
		if err := json.Unmarshal(raw, &items); err != nil {
			return err
		}
		out.WriteByte('[')
		for i, item := range items {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := sortProperties(out, item, false); err != nil {
				return err
			}
		}
		out.WriteByte(']')
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil {
		return err
	}
	type member struct {
		key   string
		value json.RawMessage
	}
	var members []member
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return err
		}
		members = append(members, member{t.(string), v})
	}
	if sorted {
		sort.SliceStable(members, func(i, j int) bool { return members[i].key < members[j].key })
	}
	out.WriteByte('{')
	for i, m := range members {
		if i > 0 {
			out.WriteByte(',')
		}
		k, _ := json.Marshal(m.key)
		out.Write(k)
		out.WriteByte(':')
		if err := sortProperties(out, m.value, !sorted && m.key == "properties"); err != nil {
			return err
		}
	}
	out.WriteByte('}')
	return nil
}
