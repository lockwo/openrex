package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Rex decodes a control request in phases, and its errors name the phase:
//
//   - the netapi phase checks the payload is an object and decodes the
//     session ID, or the whole input for methods with a named input type:
//     netapi: decoding args for "method": ...
//   - the input phase decodes the rest into a typed struct:
//     decoding input: ...
//   - schema validation checks required keys are present and nulls only
//     where the schema allows them:
//     validating input: validating root: ...
//   - semantic validation checks values:
//     input: validating: ...
//
// The helpers below reproduce those phases and their messages.

// sessionOnlyType is the netapi input type of methods that take a session
// and more, as it prints in decoding errors.
const sessionOnlyType = `struct { SessionID apitypes.SessionID "json:\"session_id\"" }`

func netapiError(method, text string) error {
	return &fault{400, fmt.Sprintf("netapi: decoding args for %q: %s", method, text)}
}

// jsonKind names a JSON value the way decoding errors do.
func jsonKind(raw json.RawMessage) string {
	switch raw[0] {
	case '[':
		return "array"
	case '"':
		return "string"
	case 't', 'f':
		return "bool"
	case '{':
		return "object"
	default:
		return "number"
	}
}

// rexNetapiSession runs the netapi phase of a session method: an object
// payload with a session_id that names a session.
func rexNetapiSession(method string, raw json.RawMessage) (string, map[string]json.RawMessage, error) {
	if raw = bytes.TrimSpace(raw); len(raw) == 0 || string(raw) == "null" {
		raw = json.RawMessage(`{}`)
	}
	if raw[0] != '{' {
		return "", nil, netapiError(method, fmt.Sprintf("json: cannot unmarshal %s into Go value of type %s", jsonKind(raw), sessionOnlyType))
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		return "", nil, netapiError(method, err.Error())
	}
	v, ok := keys["session_id"]
	if !ok || string(v) == "null" {
		return "", nil, netapiError(method, "session_id is required")
	}
	var sid string
	if err := json.Unmarshal(v, &sid); err != nil {
		return "", nil, netapiError(method, err.Error())
	}
	if !strings.HasPrefix(sid, "session:") {
		return "", nil, netapiError(method, fmt.Sprintf("session_id: session ID must start with \"session:\": %q", sid))
	}
	u, err := uuid.Parse(sid[len("session:"):])
	if err != nil {
		return "", nil, netapiError(method, fmt.Sprintf("session_id: invalid session ID UUID: %v", err))
	}
	if u != uuid.Nil {
		sid = "session:" + u.String()
	}
	return sid, keys, nil
}

// rexNetapiKey checks an idempotency_key argument in the netapi phase,
// which reads it before anything else in an object payload. Null and
// absence mean no key.
func rexNetapiKey(method string, raw json.RawMessage) (string, error) {
	var keys map[string]json.RawMessage
	if raw = bytes.TrimSpace(raw); len(raw) == 0 || raw[0] != '{' || json.Unmarshal(raw, &keys) != nil {
		return "", nil
	}
	v, ok := keys["idempotency_key"]
	if !ok || string(v) == "null" {
		return "", nil
	}
	var key string
	if json.Unmarshal(v, &key) != nil {
		return "", netapiError(method, "idempotency_key must be a string")
	}
	if len(key) > 128 {
		return "", netapiError(method, fmt.Sprintf("idempotency_key is %d bytes, and the limit is 128", len(key)))
	}
	return key, nil
}

// rexNetapiSessionKeyed is rexNetapiSession for a method that also takes
// an idempotency_key.
func rexNetapiSessionKeyed(method string, raw json.RawMessage) (string, map[string]json.RawMessage, string, error) {
	key, err := rexNetapiKey(method, raw)
	if err != nil {
		return "", nil, "", err
	}
	sid, keys, err := rexNetapiSession(method, raw)
	return sid, keys, key, err
}

// rexNetapiStruct runs the netapi phase of a method whose whole input is
// one named type, decoding into dst (a pointer to it).
func rexNetapiStruct(method string, raw json.RawMessage, dst any) error {
	if raw = bytes.TrimSpace(raw); len(raw) == 0 || string(raw) == "null" {
		raw = json.RawMessage(`{}`)
	}
	if raw[0] != '{' {
		t := reflect.TypeOf(dst).Elem()
		return netapiError(method, fmt.Sprintf("json: cannot unmarshal %s into Go value of type %s", jsonKind(raw), t))
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return netapiError(method, err.Error())
	}
	return nil
}

// RexNetapiDecode is rexNetapiStruct for methods the control handler
// answers itself.
func RexNetapiDecode(method string, raw json.RawMessage, dst any) error {
	return rexNetapiStruct(method, raw, dst)
}

// rexInputError is the input phase's decoding error.
func rexInputError(err error) error {
	return &fault{400, "decoding input: " + err.Error()}
}

// rexInputDecode runs the input phase: decoding the whole payload into dst.
func rexInputDecode(raw json.RawMessage, dst any) error {
	if err := json.Unmarshal(raw, dst); err != nil {
		return rexInputError(err)
	}
	return nil
}

// rexInputID checks an ID argument decoded as a plain string, reporting in
// the input phase. A nil UUID parses as no ID.
func rexInputID(kind, v string) (string, error) {
	if !strings.HasPrefix(v, kind+":") {
		return "", &fault{400, fmt.Sprintf("decoding input: %s ID must start with %q: %q", kind, kind+":", v)}
	}
	text := v[len(kind)+1:]
	u, err := uuid.Parse(text)
	if err != nil {
		return "", &fault{400, fmt.Sprintf("decoding input: invalid %s ID UUID: %v", kind, err)}
	}
	if u == uuid.Nil {
		return "", nil
	}
	if len(text) == 36 && !strings.ContainsAny(text, "ABCDEF") {
		return v, nil
	}
	return kind + ":" + u.String(), nil
}

// rexSchema runs schema validation: required keys present, and null only
// where wants omits the field. wants maps every validated field to its
// schema type for null errors; a field missing from wants is nullable.
func rexSchema(keys map[string]json.RawMessage, required []string, wants map[string]string) error {
	var missing []string
	for _, k := range required {
		if _, ok := keys[k]; !ok {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return &fault{400, fmt.Sprintf("validating input: validating root: required: missing properties: %q", missing)}
	}
	for _, k := range slices.Sorted(maps.Keys(wants)) {
		if v, ok := keys[k]; ok && string(v) == "null" {
			want := wants[k]
			return &fault{400, fmt.Sprintf("validating input: validating root: validating /properties/%s: type: <invalid reflect.Value> has type \"null\", want %q", k, want)}
		}
	}
	return nil
}

// rexInputStringID decodes an optional ID argument as a plain string, the
// way the input phase decodes IDs outside the session.
func rexInputStringID(keys map[string]json.RawMessage, field, kind string) (string, error) {
	v, ok := keys[field]
	if !ok || string(v) == "null" {
		return "", nil
	}
	var id string
	if err := json.Unmarshal(v, &id); err != nil {
		return "", rexInputError(err)
	}
	return rexInputID(kind, id)
}

// rexInputRequired reports a missing or null argument the semantic phase
// requires.
func rexInputRequired(field string) error {
	return &fault{400, "input: validating: " + field + " is required"}
}

// rexLabelCheck validates a label's length the way Rex reports it.
func rexLabelCheck(label string) error {
	if utf8.RuneCountInString(label) > 128 {
		return &fault{400, "input: validating: label must be at most 128 characters"}
	}
	return nil
}

// rexInputString decodes an optional string argument as a plain string.
func rexInputString(keys map[string]json.RawMessage, field string) (string, error) {
	v, ok := keys[field]
	if !ok || string(v) == "null" {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		return "", rexInputError(err)
	}
	return s, nil
}

// rexSchemaSpec is what Rex's validation phase checks of a session
// method's arguments; see rexSchema.
type rexSchemaSpec struct {
	required []string
	wants    map[string]string
}

// rexKeyedMethods take an idempotency_key, which Rex checks before the
// session.
var rexKeyedMethods = map[string]bool{"session.new_block": true, "session.new_layer": true, "session.new_split": true, "session.new_window": true}

// rexSessionArgs runs every decoding phase of a session method: the netapi
// phase on session_id (and idempotency_key), the input phase decoding the
// payload into dst, and the schema's required and null checks. A string
// field named SessionID in dst gets the canonical session ID. Unknown keys
// are ignored.
func rexSessionArgs(method string, raw json.RawMessage, dst any) (map[string]json.RawMessage, error) {
	var sid string
	var keys map[string]json.RawMessage
	var err error
	if rexKeyedMethods[method] {
		sid, keys, _, err = rexNetapiSessionKeyed(method, raw)
		// The netapi phase takes the key, so a null one never reaches
		// schema validation.
		if string(keys["idempotency_key"]) == "null" {
			delete(keys, "idempotency_key")
		}
	} else {
		sid, keys, err = rexNetapiSession(method, raw)
	}
	if err != nil {
		return nil, err
	}
	if raw = bytes.TrimSpace(raw); len(raw) == 0 || string(raw) == "null" {
		raw = json.RawMessage(`{}`)
	}
	if err := rexInputDecode(raw, dst); err != nil {
		return nil, err
	}
	if f := reflect.ValueOf(dst).Elem().FieldByName("SessionID"); f.IsValid() && f.Kind() == reflect.String {
		f.SetString(sid)
	}
	spec := rexSessionSchemas[method]
	if err := rexSchema(keys, spec.required, spec.wants); err != nil {
		return nil, err
	}
	return keys, nil
}

// rexShownID is how Rex names a missing ID in a not-found error: the nil
// UUID of its kind.
func rexShownID(kind, id string) string {
	if id == "" {
		return kind + ":00000000-0000-0000-0000-000000000000"
	}
	return id
}
