package apitypes

import (
	"encoding/json"

	"github.com/lockwo/openrex/internal/apitypes/data"
)

// ClientListInput is client.list's input.
type ClientListInput struct {
	SessionID SessionID    `json:"session_id"`
	Kinds     []ClientKind `json:"kinds"`
}

// ClientInspectInput is client.inspect's input.
type ClientInspectInput struct {
	ClientID ClientID `json:"client_id"`
}

// ClientSetLabelInput is client.set_label's input.
type ClientSetLabelInput struct {
	Label string `json:"label"`
}

// UnmarshalJSON reads a client kind. A kind that isn't a string names no
// kind, so it matches no client.
func (k *ClientKind) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) != nil {
		s = ""
	}
	*k = ClientKind(s)
	return nil
}

// ClientKeymapInput is client.keymap's input.
type ClientKeymapInput struct {
	Actions       []Action      `json:"actions"`
	ServerActions ActionListing `json:"server_actions"`
	Defaults      []KeymapLayer `json:"defaults"`
	Overrides     []KeymapLayer `json:"overrides"`
}

// ClientActionInput is client.action's input.
type ClientActionInput struct {
	Action    string          `json:"action"`
	Args      json.RawMessage `json:"args"`
	Origin    ActionOrigin    `json:"origin"`
	SessionID SessionID       `json:"session_id"`
	BlockID   BlockID         `json:"block_id"`
	Servers   []ActionServer  `json:"servers"`
	Server    string          `json:"server"`
}

// ClientPerformInput is client.perform's input.
type ClientPerformInput struct {
	ClientID  ClientID        `json:"client_id"`
	Action    string          `json:"action"`
	Args      json.RawMessage `json:"args"`
	Origin    ActionOrigin    `json:"origin"`
	SessionID SessionID       `json:"session_id"`
	BlockID   BlockID         `json:"block_id"`
	TimeoutMS int             `json:"timeout_ms"`
}

// ClientReplyInput is client.reply's input.
type ClientReplyInput struct {
	CallID string           `json:"call_id"`
	Result json.RawMessage  `json:"result"`
	Error  *ClientCallError `json:"error"`
}

// ClientUndoCloseInput is client.undo_close's input.
type ClientUndoCloseInput struct{}

// BlockCreatorListInput is block_creator.list's input.
type BlockCreatorListInput struct{}

// FocusHistoryReverseInput is focus_history.reverse's input.
type FocusHistoryReverseInput struct {
	SessionID    SessionID `json:"session_id"`
	NotSessionID SessionID `json:"not_session_id"`
	WindowID     WindowID  `json:"window_id"`
	NotWindowID  WindowID  `json:"not_window_id"`
	Cursor       *uint64   `json:"cursor"`
}

// DataConnectInput is data.connect's input.
type DataConnectInput struct {
	SessionID   SessionID `json:"session_id"`
	BlockID     BlockID   `json:"block_id"`
	DataRefID   data.Ref  `json:"data_ref_id"`
	Subprotocol string    `json:"subprotocol"`
}
