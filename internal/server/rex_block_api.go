package server

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"slices"
	"sync"
)

// rex_block_api.json holds the API of each kind of block as Rex 1.0.0
// describes it in block_creator.list and session.describe_block: its
// methods, with their schemas and actions, and its events. It is served
// as it is, so that member order and wording stay Rex's.
//
// go run ./tools/rexgen reference -rex /path/to/rex regenerates it.
//
//go:embed rex_block_api.json
var blockAPIJSON []byte

const terminalCreator = "com.superlogical.terminal"

type blockAction struct {
	Name        string `json:"name"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Category    string `json:"category"`
	Keywords    string `json:"keywords"`
}

type blockMethod struct {
	Description string          `json:"description"`
	Input       json.RawMessage `json:"input_schema"`
	Output      json.RawMessage `json:"output_schema"`
	Actions     json.RawMessage `json:"actions"`
	actions     []blockAction
	schema      rexSchemaSpec // the input schema's checks
}

type blockType struct {
	creator string
	flavors []string
	api     json.RawMessage
	methods map[string]blockMethod
	names   []string // sorted
}

var blockTypeList = sync.OnceValue(func() []*blockType {
	var raw []struct {
		Name string          `json:"name"`
		API  json.RawMessage `json:"api"`
	}
	if err := json.Unmarshal(blockAPIJSON, &raw); err != nil {
		panic("rex_block_api.json: " + err.Error())
	}
	flavors := map[string][]string{
		fsCreator:         {fsFlavor},
		onboardingCreator: {onboardingFlavor},
		terminalCreator:   {terminalCreator + ".shell"},
		tunnelCreator:     {dialFlavor, listenFlavor},
	}
	var out []*blockType
	for _, r := range raw {
		var api struct {
			Methods map[string]blockMethod `json:"methods"`
		}
		if err := json.Unmarshal(r.API, &api); err != nil {
			panic("rex_block_api.json: " + err.Error())
		}
		t := &blockType{creator: r.Name, flavors: flavors[r.Name], api: r.API, methods: api.Methods}
		for name, m := range api.Methods {
			if len(m.Actions) > 0 {
				if err := json.Unmarshal(m.Actions, &m.actions); err != nil {
					panic("rex_block_api.json: " + err.Error())
				}
			}
			var schema struct {
				Required   []string `json:"required"`
				Properties map[string]struct {
					Type any `json:"type"`
				} `json:"properties"`
			}
			if err := json.Unmarshal(m.Input, &schema); err != nil {
				panic("rex_block_api.json: " + err.Error())
			}
			m.schema.required = schema.Required
			for k, v := range schema.Properties {
				if t, ok := v.Type.(string); ok {
					if m.schema.wants == nil {
						m.schema.wants = map[string]string{}
					}
					m.schema.wants[k] = t
				}
			}
			api.Methods[name] = m
			t.names = append(t.names, name)
		}
		slices.Sort(t.names)
		out = append(out, t)
	}
	return out
})

// blockAPI is the API of the blocks creator makes.
func blockAPI(creator string) *blockType {
	for _, t := range blockTypeList() {
		if t.creator == creator {
			return t
		}
	}
	panic("no block API for " + creator)
}

type helpMethod struct {
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Invoke      map[string]string `json:"invoke"`
	Args        json.RawMessage   `json:"args_schema"`
	Output      json.RawMessage   `json:"output_schema"`
	Actions     json.RawMessage   `json:"actions,omitempty"`
	Notes       []string          `json:"validation_notes"`
}

type helpBlockType struct {
	Creator string       `json:"creator"`
	Flavors []string     `json:"flavors"`
	Methods []helpMethod `json:"methods"`
}

// blockTypes describes every block's methods for help.all.
func blockTypes() []helpBlockType {
	var out []helpBlockType
	for _, t := range blockTypeList() {
		h := helpBlockType{Creator: t.creator, Flavors: t.flavors}
		for _, name := range t.names {
			m := t.methods[name]
			invoke := t.creator + "." + name
			h.Methods = append(h.Methods, helpMethod{name, m.Description, map[string]string{"method": invoke}, m.Input, m.Output, m.Actions,
				[]string{"Call it as `" + invoke + "` with `session_id`, `block_id`, and this method's own arguments under `args`."}})
		}
		out = append(out, h)
	}
	return out
}

// rexBlockArgs runs the input and schema phases of a block method's
// arguments: decoding them into dst, one of Rex's argument types, then the
// method's input schema. Absent arguments are an empty object.
func rexBlockArgs(creator, method string, args json.RawMessage, dst any) error {
	if args = bytes.TrimSpace(args); len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	if err := rexInputDecode(args, dst); err != nil {
		return err
	}
	if string(args) == "null" {
		return &fault{400, `validating input: validating root: type: <invalid reflect.Value> has type "null", want "object"`}
	}
	var keys map[string]json.RawMessage
	_ = json.Unmarshal(args, &keys)
	spec := blockAPI(creator).methods[method].schema
	return rexSchema(keys, spec.required, spec.wants)
}
