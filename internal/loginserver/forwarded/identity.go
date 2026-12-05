// Package forwarded carries the identity of a caller from the login server
// to the account server it forwards the caller to, in a request header.
package forwarded

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// Header names the caller on a request the login server forwards.
const Header = "X-Rex-Forwarded-Identity"

// Identity is the caller the login server identified, and the account it
// chose for them.
type Identity struct {
	Principal map[string]any
	Account   string
}

type wire struct {
	V         int             `json:"v"`
	Principal json.RawMessage `json:"principal"`
	Account   string          `json:"account"`
}

// Encode writes id as the header's value: unpadded base64url JSON.
func Encode(id Identity) (string, error) {
	p, err := json.Marshal(id.Principal)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(wire{V: 1, Principal: p, Account: id.Account})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Decode reads a header value that Encode wrote.
func Decode(s string) (Identity, error) {
	if s == "" {
		return Identity{}, errors.New("missing forwarded identity")
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return Identity{}, fmt.Errorf("decoding forwarded identity: %w", err)
	}
	var w wire
	if err := json.Unmarshal(b, &w); err != nil {
		return Identity{}, fmt.Errorf("decoding forwarded identity: %w", err)
	}
	if w.V != 1 {
		return Identity{}, fmt.Errorf("forwarded identity version must be 1 (got %d)", w.V)
	}
	var p map[string]any
	if err := json.Unmarshal(w.Principal, &p); err != nil || len(p) == 0 {
		return Identity{}, errors.New("forwarded identity has no principal")
	}
	if kind, _ := p["kind"].(string); kind == "" {
		return Identity{}, errors.New("forwarded principal has no kind")
	}
	if w.Account == "" {
		return Identity{}, errors.New("forwarded identity has no account")
	}
	return Identity{Principal: p, Account: w.Account}, nil
}
