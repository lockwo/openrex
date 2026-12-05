package script

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/lockwo/openrex/internal/clicolor"
)

// runAction performs one action by name, as rex do does: an action from
// init.lua or a block method through client.action, or a client's own
// action through client.perform. Like Rex, it resolves only the targets
// the kind of action needs: a block action its block, within -s, a
// client action its client first, an init.lua action nothing before it
// is known to exist.
func runAction(o options, stdout, stderr io.Writer) int {
	fail := func(code int, err error) int { clicolor.Error(stderr, err); return code }
	c := newClient()
	defer c.close()
	name := o.name
	kind, err := c.actionKind(name)
	if err != nil {
		return fail(exitCode(err), errors.New(message(err)))
	}
	missing := func() int {
		return fail(1, fmt.Errorf("no action named %q. Run \"openrex actions\" to list them.", name))
	}
	switch kind {
	case "block":
		t, err := c.resolve("block", o.block, o.session)
		if err != nil {
			return fail(exitCode(err), err)
		}
		c.session, _ = t["session_id"].(string)
		c.block, _ = t["block_id"].(string)
	case "config":
		if err := c.target(o.session, o.block); err != nil {
			km, kerr := c.call("client.keymap", object{"server_actions": "all"})
			if kerr == nil && !hasAction(km, name) {
				return missing()
			}
			return fail(exitCode(err), err)
		}
	}
	print := func(v any) int {
		if v == nil {
			return 0
		}
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		if o.pretty {
			enc.SetIndent("", "  ")
		}
		if err := enc.Encode(v); err != nil {
			return fail(1, err)
		}
		return 0
	}
	usage := func(err error) int { clicolor.Error(stderr, err); writeDoUsage(stderr); return 2 }
	if kind == "client" {
		id, err := c.clientTarget()
		if err != nil {
			return fail(exitCode(err), errors.New(message(err)))
		}
		if err := c.target(o.session, o.block); err != nil {
			return fail(exitCode(err), err)
		}
		if len(o.pairs) > 0 {
			info, err := c.call("client.inspect", object{"client_id": id})
			if err != nil {
				return fail(exitCode(err), errors.New(message(err)))
			}
			if o.args, err = typeArgs(actionSchema(info, name), o.pairs); err != nil {
				return usage(err)
			}
		}
		res, err := c.perform(id, name, o.args, o.origin)
		if err != nil {
			return fail(exitCode(err), errors.New(message(err)))
		}
		return print(res["result"])
	}
	if len(o.pairs) > 0 {
		km, err := c.call("client.keymap", object{"server_actions": "all"})
		if err != nil {
			return fail(exitCode(err), errors.New(message(err)))
		}
		if o.args, err = typeArgs(actionSchema(km, name), o.pairs); err != nil {
			return usage(err)
		}
	}
	req := object{"action": name, "origin": o.origin}
	if len(o.args) > 0 {
		req["args"] = o.args
	}
	if c.session != "" {
		req["session_id"] = c.session
	}
	if c.block != "" {
		req["block_id"] = c.block
	}
	res, err := c.call("client.action", req)
	if err != nil {
		var e *apiError
		if errors.As(err, &e) && e.code == 404 && strings.HasPrefix(e.message, "the configuration file defines no action") {
			return missing()
		}
		return fail(exitCode(err), errors.New(message(err)))
	}
	queued, _ := res["client_actions"].([]any)
	if len(queued) > 0 {
		if os.Getenv("REX_CLIENT") == "" {
			return fail(1, fmt.Errorf("%s ran, but its %d client actions were not delivered: no client is targeted. Use -C.", name, len(queued)))
		}
		id, err := c.clientTarget()
		if err != nil {
			return fail(exitCode(err), fmt.Errorf("%s ran, but its %d client actions were not delivered: %s", name, len(queued), message(err)))
		}
		for _, q := range queued {
			item, _ := q.(object)
			action, _ := item["action"].(string)
			args, _ := item["args"].(object)
			if _, err := c.perform(id, action, args, o.origin); err != nil {
				return fail(exitCode(err), fmt.Errorf("%s ran, but its client action %s failed: %s", name, action, message(err)))
			}
		}
	}
	return print(res["result"])
}

// clientTarget resolves -C, or REX_CLIENT, to a client ID. Without either,
// it is the default client: the app connected most recently.
func (c *client) clientTarget() (string, error) {
	query := os.Getenv("REX_CLIENT")
	data, err := c.call("target.resolve", object{"kinds": []string{"client"}, "queries": []string{query}})
	if err != nil {
		return "", err
	}
	rows, _ := data["results"].([]any)
	if len(rows) != 1 {
		return "", errors.New("invalid target.resolve response")
	}
	result, _ := rows[0].(object)
	if target, _ := result["target"].(object); result["status"] == "resolved" && target != nil {
		id, _ := target["client_id"].(string)
		return id, nil
	}
	shown := fmt.Sprintf("%q", query)
	if query == "" {
		shown = "default"
	}
	if reason, _ := result["reason"].(string); reason != "" {
		return "", &apiError{code: 404, message: fmt.Sprintf("client target %s not found: %s", shown, reason)}
	}
	if result["status"] == "ambiguous" {
		return "", &apiError{code: 404, message: fmt.Sprintf("client target %s is ambiguous", shown)}
	}
	return "", &apiError{code: 404, message: fmt.Sprintf("client target %s not found", shown)}
}

func (c *client) perform(id, action string, args object, origin string) (object, error) {
	req := object{"client_id": id, "action": action, "origin": origin}
	if len(args) > 0 {
		req["args"] = args
	}
	if c.session != "" {
		req["session_id"] = c.session
	}
	if c.block != "" {
		req["block_id"] = c.block
	}
	return c.call("client.perform", req)
}

func message(err error) string {
	var e *apiError
	if errors.As(err, &e) {
		return e.message
	}
	return err.Error()
}

// exitCode follows rex: 3 for something that wasn't found, 4 when the
// server can't be reached, otherwise 1.
func exitCode(err error) int {
	var t *targetError
	if errors.As(err, &t) {
		return 3
	}
	var e *apiError
	if !errors.As(err, &e) {
		return 4
	}
	if e.code == 404 {
		return 3
	}
	return 1
}

// writeDoUsage writes the usage trailer of a bad do command line.
func writeDoUsage(w io.Writer) {
	clicolor.Trailer(w, "openrex do (ACTION | SCRIPT | -e CODE) [KEY=VALUE...] [flags]", "openrex do")
}

// actionKind says what performs the action name: "block" for a method or
// action of a block type the server has, "client" for another dotted name,
// which only a client offers, and "config" for an action of init.lua.
func (c *client) actionKind(name string) (string, error) {
	if !strings.Contains(name, ".") {
		return "config", nil
	}
	if !strings.HasPrefix(name, "com.superlogical.") {
		return "client", nil
	}
	list, err := c.call("block_creator.list", nil)
	if err != nil {
		return "", err
	}
	creators, _ := list["creators"].([]any)
	for _, v := range creators {
		if cr, _ := v.(object); cr != nil {
			if n, _ := cr["name"].(string); n != "" && strings.HasPrefix(name, n+".") {
				return "block", nil
			}
		}
	}
	return "client", nil
}

// hasAction reports whether a list of actions, as client.keymap and
// client.inspect return them, names name.
func hasAction(res object, name string) bool {
	list, _ := res["actions"].([]any)
	for _, a := range list {
		if a, _ := a.(object); a != nil && a["name"] == name {
			return true
		}
	}
	return false
}

// actionSchema finds an action's argument schema in a list of actions, as
// client.keymap and client.inspect return them.
func actionSchema(res object, name string) object {
	list, _ := res["actions"].([]any)
	for _, a := range list {
		if a, _ := a.(object); a != nil && a["name"] == name {
			schema, _ := a["args"].(object)
			return schema
		}
	}
	return nil
}

// typeArgs reads KEY=VALUE arguments as the types the action's schema
// declares. Without a schema, a value's type comes from how it is written.
func typeArgs(schema object, pairs [][2]string) (object, error) {
	props, _ := schema["properties"].(object)
	out := object{}
	for _, kv := range pairs {
		k, v := kv[0], kv[1]
		if len(props) == 0 {
			out[k] = inferValue(v)
			continue
		}
		prop, ok := props[k].(object)
		if !ok {
			return nil, fmt.Errorf("no argument named %q; the action takes %s", k, argList(schema))
		}
		typ, _ := prop["type"].(string)
		switch typ {
		case "string":
			out[k] = v
		case "number", "integer":
			n, err := strconv.ParseFloat(v, 64)
			if err != nil {
				return nil, fmt.Errorf("%s: expected a number, got %q", k, v)
			}
			out[k] = n
		case "boolean":
			switch strings.ToLower(v) {
			case "true", "t", "1", "yes", "y", "on":
				out[k] = true
			case "false", "f", "0", "no", "n", "off":
				out[k] = false
			default:
				return nil, fmt.Errorf("%s: expected true or false, got %q", k, v)
			}
		case "object", "array":
			var x any
			err := json.Unmarshal([]byte(v), &x)
			_, isObj := x.(map[string]any)
			_, isList := x.([]any)
			if err != nil || typ == "object" && !isObj || typ == "array" && !isList {
				what := map[string]string{"object": "a JSON object", "array": "a JSON array"}[typ]
				return nil, fmt.Errorf("%s: expected %s, got %q", k, what, v)
			}
			out[k] = x
		default:
			out[k] = inferValue(v)
		}
	}
	return out, nil
}

func inferValue(v string) any {
	var x any = v
	trimmed := strings.TrimSpace(v)
	if v == "true" || v == "false" || v == "null" || (trimmed != "" && strings.ContainsRune("{[-0123456789", rune(trimmed[0]))) {
		if err := json.Unmarshal([]byte(v), &x); err != nil {
			x = v
		}
	}
	return x
}

// argList names an action's arguments: required ones first, then optional
// ones followed by ?, each group sorted.
func argList(schema object) string {
	props, _ := schema["properties"].(object)
	required := map[string]bool{}
	list, _ := schema["required"].([]any)
	for _, r := range list {
		if s, ok := r.(string); ok {
			required[s] = true
		}
	}
	var must, may []string
	for k := range props {
		if required[k] {
			must = append(must, k)
		} else {
			may = append(may, k+"?")
		}
	}
	sort.Strings(must)
	sort.Strings(may)
	return strings.Join(append(must, may...), ", ")
}
