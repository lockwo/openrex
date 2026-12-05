package config

import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"slices"
	"strings"
)

// jsonType names a decoded JSON value's type as JSON Schema does, with
// whole numbers as integer.
func jsonType(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case float64:
		if x == math.Trunc(x) && !math.IsInf(x, 0) {
			return "integer"
		}
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "unknown"
}

func typeAllows(want any, got string) bool {
	var list []string
	switch w := want.(type) {
	case string:
		list = []string{w}
	case []any:
		for _, x := range w {
			if s, ok := x.(string); ok {
				list = append(list, s)
			}
		}
	default:
		return true
	}
	for _, t := range list {
		if t == got || t == "number" && got == "integer" {
			return true
		}
	}
	return false
}

func typeText(want any) string {
	if s, ok := want.(string); ok {
		return s
	}
	var parts []string
	if l, ok := want.([]any); ok {
		for _, x := range l {
			parts = append(parts, fmt.Sprint(x))
		}
	}
	return strings.Join(parts, " or ")
}

// ValidateArgs checks args against a JSON Schema, reporting the first problem
// the way Rex words it, or "" when the arguments match.
func ValidateArgs(schema json.RawMessage, args any) string {
	var s map[string]any
	if err := json.Unmarshal(schema, &s); err != nil {
		return ""
	}
	if args == nil {
		args = map[string]any{}
	}
	return validate(s, args, "", true)
}

func validate(s map[string]any, v any, path string, top bool) string {
	got := jsonType(v)
	if want, ok := s["type"]; ok && !typeAllows(want, got) {
		if path == "" {
			return fmt.Sprintf("must be %s, not %s", typeText(want), got)
		}
		return fmt.Sprintf("%q must be %s, not %s", path, typeText(want), got)
	}
	prefix := ""
	if path != "" {
		prefix = fmt.Sprintf("property %q: ", path)
	}
	if enum, ok := s["enum"].([]any); ok {
		found := false
		for _, e := range enum {
			a, _ := json.Marshal(e)
			b, _ := json.Marshal(v)
			found = found || string(a) == string(b)
		}
		if !found {
			parts := make([]string, len(enum))
			for i, e := range enum {
				parts[i] = fmt.Sprint(e)
			}
			return fmt.Sprintf("%senum: %v does not equal any of: [%s]", prefix, v, strings.Join(parts, " "))
		}
	}
	if n, ok := v.(float64); ok {
		if m, ok := s["minimum"].(float64); ok && n < m {
			return fmt.Sprintf("%sminimum: %s is less than %f", prefix, new(big.Rat).SetFloat64(n).String(), m)
		}
		if m, ok := s["maximum"].(float64); ok && n > m {
			return fmt.Sprintf("%smaximum: %s is greater than %f", prefix, new(big.Rat).SetFloat64(n).String(), m)
		}
	}
	if obj, ok := v.(map[string]any); ok {
		props, _ := s["properties"].(map[string]any)
		if req, ok := s["required"].([]any); ok {
			for _, r := range req {
				name, _ := r.(string)
				if _, ok := obj[name]; !ok {
					if path == "" {
						return fmt.Sprintf("missing required property %q", name)
					}
					return fmt.Sprintf("%smissing required property %q", prefix, name)
				}
			}
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			sub, known := props[k].(map[string]any)
			if !known {
				if ap, ok := s["additionalProperties"].(bool); ok && !ap {
					if path == "" {
						return fmt.Sprintf("unknown property %q", k)
					}
					return fmt.Sprintf("%sunknown property %q", prefix, k)
				}
				continue
			}
			child := k
			if path != "" {
				child = path + "." + k
			}
			if msg := validate(sub, obj[k], child, false); msg != "" {
				return msg
			}
		}
	}
	if list, ok := v.([]any); ok {
		if items, ok := s["items"].(map[string]any); ok {
			for i, x := range list {
				if msg := validate(items, x, fmt.Sprintf("%s[%d]", path, i), false); msg != "" {
					return msg
				}
			}
		}
	}
	return ""
}

// ArgNames lists a schema's arguments for rex actions: required first, then
// the optional ones followed by ?, each group sorted. A schema without
// properties is listed by its type.
func ArgNames(schema json.RawMessage) string {
	var s map[string]any
	if len(schema) == 0 || json.Unmarshal(schema, &s) != nil {
		return ""
	}
	props, _ := s["properties"].(map[string]any)
	if len(props) == 0 {
		if t, ok := s["type"].(string); ok {
			return t
		}
		return ""
	}
	required := map[string]bool{}
	if req, ok := s["required"].([]any); ok {
		for _, r := range req {
			if name, ok := r.(string); ok {
				required[name] = true
			}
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
	slices.Sort(must)
	slices.Sort(may)
	return strings.Join(append(must, may...), ", ")
}
