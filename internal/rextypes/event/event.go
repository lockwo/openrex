// Package event mirrors Rex's block input event envelope, which its
// decoding errors name.
package event

import (
	"encoding/json"
	"errors"
	"fmt"
)

type jsonEventEnvelope struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

// Event is an input event for a block: a type and its payload. Decoding
// requires the type, even of a null event.
type Event struct {
	Type    string
	Payload json.RawMessage
}

// UnmarshalJSON decodes the envelope.
func (e *Event) UnmarshalJSON(b []byte) error {
	var env jsonEventEnvelope
	if err := json.Unmarshal(b, &env); err != nil {
		return fmt.Errorf("decoding event envelope: %w", err)
	}
	if env.Type == "" {
		return errors.New("event type is required")
	}
	e.Type, e.Payload = env.Type, env.Payload
	return nil
}
