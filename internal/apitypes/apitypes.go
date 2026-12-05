// Package apitypes mirrors the reference Rex server's request types. Its
// decoding and validation errors name these types and packages, so OpenRex
// decodes requests through types with the same names to report the same
// errors.
package apitypes

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/lockwo/openrex/internal/hosts"
)

// id is a control ID such as session:<uuid>. Decoding checks the kind
// prefix after the string itself, so a wrong JSON type reports the string
// decoding error and a wrong prefix reports the kind. JSON null and the nil
// UUID decode as the zero ID, which names nothing.
type id struct {
	kind string
	s    string
}

func (v *id) unmarshal(b []byte) error {
	if string(b) == "null" {
		v.s = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if !strings.HasPrefix(s, v.kind+":") {
		return fmt.Errorf("%s ID must start with %q: %q", v.kind, v.kind+":", s)
	}
	u, err := uuid.Parse(s[len(v.kind)+1:])
	if err != nil {
		return fmt.Errorf("invalid %s ID UUID: %v", v.kind, err)
	}
	v.s = ""
	if u != uuid.Nil {
		v.s = v.kind + ":" + u.String()
	}
	return nil
}

// SessionID is a session:<uuid> argument.
type SessionID struct{ id }

// UnmarshalJSON decodes and checks the session prefix.
func (v *SessionID) UnmarshalJSON(b []byte) error {
	v.kind = "session"
	return v.id.unmarshal(b)
}

// String is the whole ID.
func (v SessionID) String() string { return v.s }

// WindowID is a window:<uuid> argument.
type WindowID struct{ id }

// UnmarshalJSON decodes and checks the window prefix.
func (v *WindowID) UnmarshalJSON(b []byte) error {
	v.kind = "window"
	return v.id.unmarshal(b)
}

// String is the whole ID.
func (v WindowID) String() string { return v.s }

// BlockID is a block:<uuid> argument.
type BlockID struct{ id }

// UnmarshalJSON decodes and checks the block prefix.
func (v *BlockID) UnmarshalJSON(b []byte) error {
	v.kind = "block"
	return v.id.unmarshal(b)
}

// String is the whole ID.
func (v BlockID) String() string { return v.s }

// ClientID is a client:<uuid> argument.
type ClientID struct{ id }

// UnmarshalJSON decodes and checks the client prefix.
func (v *ClientID) UnmarshalJSON(b []byte) error {
	v.kind = "client"
	return v.id.unmarshal(b)
}

// String is the whole ID.
func (v ClientID) String() string { return v.s }

// Label is a session, window or block label.
type Label string

// ActionOrigin is where an action came from, such as key or cli.
type ActionOrigin string

// ActionServer is a server an action can reach: the name the action uses
// for it and its ID.
type ActionServer struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

// ActionListing chooses how keymap actions are listed.
type ActionListing string

// ClientKind is a kind of client, such as app or cli.
type ClientKind string

// TargetKind is a kind of target, such as session or block.
type TargetKind string

// BlockOwnMode is how a client takes a block.
type BlockOwnMode string

// LayerState is a floating layer's state.
type LayerState string

// Action is a client action as keymaps list it.
type Action struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Title string `json:"title"`
}

// ClientCallError is a reply's error.
type ClientCallError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// KeymapLayer is one layer of key bindings.
type KeymapLayer struct {
	Name     string          `json:"name"`
	Bindings []KeymapBinding `json:"bindings"`
	Removals []KeymapBinding `json:"removals,omitempty"`
}

// KeymapBinding binds keys to an action.
type KeymapBinding struct {
	Keys   []string         `json:"keys"`
	Action string           `json:"action"`
	Args   *json.RawMessage `json:"args,omitempty"`
}

// TargetContext narrows a target request to a block.
type TargetContext struct {
	SessionID string `json:"session_id"`
	BlockID   string `json:"block_id"`
	ClientID  string `json:"client_id"`
}

// TargetScope narrows a target request to part of the tree.
type TargetScope struct {
	Session string `json:"session"`
	Window  string `json:"window,omitempty"`
}

// VersionInput is server.version's input.
type VersionInput struct{}

// ServerWhoamiInput is server.whoami's input.
type ServerWhoamiInput struct{}

// ServerStatusInput is server.status's input.
type ServerStatusInput struct{}

// ServerConfigReloadInput is server.config_reload's input.
type ServerConfigReloadInput struct{}

// ServerStopInput is server.stop's input.
type ServerStopInput struct {
	IfIdle bool `json:"if_idle"`
}

// ServerApplePrivacyStatusInput is server.apple.privacy_status's input.
type ServerApplePrivacyStatusInput struct{}

// ServerAppleGrantFileAccessInput is server.apple.grant_file_access's input.
type ServerAppleGrantFileAccessInput struct {
	Files []FileAccessRequest `json:"files"`
}

// FileAccessRequest names a file to grant access to.
type FileAccessRequest struct {
	Path  string `json:"path"`
	Token string `json:"token"`
}

// ServerPairingOpenInput is server.pairing.open's input.
type ServerPairingOpenInput struct {
	Name string `json:"name"`
}

// ServerPairingCloseInput is server.pairing.close's input.
type ServerPairingCloseInput struct{}

// ServerPairingConfirmInput is server.pairing.confirm's input.
type ServerPairingConfirmInput struct {
	DeviceID string `json:"device_id"`
}

// ServerPairingRejectInput is server.pairing.reject's input.
type ServerPairingRejectInput struct {
	DeviceID string `json:"device_id"`
}

// ServerPairingRemoveInput is server.pairing.remove's input.
type ServerPairingRemoveInput struct {
	DeviceID string `json:"device_id"`
}

// ServerTailscaleEnableInput is server.tailscale.enable's input.
type ServerTailscaleEnableInput struct {
	Hostname            string   `json:"hostname"`
	AllowTailnetMembers bool     `json:"allow_tailnet_members"`
	AuthKey             string   `json:"auth_key"`
	AdvertiseTags       []string `json:"advertise_tags"`
	ControlURL          string   `json:"control_url"`
}

// ServerTailscaleDisableInput is server.tailscale.disable's input.
type ServerTailscaleDisableInput struct{}

// ServerTailscaleLoginInput is server.tailscale.login's input.
type ServerTailscaleLoginInput struct{}

// ServerTailscaleLogoutInput is server.tailscale.logout's input.
type ServerTailscaleLogoutInput struct{}

// ServerTailscaleRenameInput is server.tailscale.rename's input.
type ServerTailscaleRenameInput struct {
	Hostname string `json:"hostname"`
}

// TargetResolveInput is target.resolve's input.
type TargetResolveInput struct {
	Kinds   []TargetKind  `json:"kinds"`
	Queries []string      `json:"queries"`
	Context TargetContext `json:"context"`
	Scope   *TargetScope  `json:"scope"`
}

// TargetCompleteInput is target.complete's input.
type TargetCompleteInput struct {
	Kinds   []TargetKind  `json:"kinds"`
	Prefix  string        `json:"prefix"`
	Context TargetContext `json:"context"`
	Scope   *TargetScope  `json:"scope"`
}

// Strings lists target kinds as plain strings.
func TargetKindStrings(kinds []TargetKind) []string {
	out := make([]string, len(kinds))
	for i, k := range kinds {
		out[i] = string(k)
	}
	return out
}

// HostID is a host:<uuid> argument, checked and canonicalized by
// hosts.ParseID.
type HostID string

// UnmarshalJSON decodes and checks a host ID.
func (v *HostID) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	id, err := hosts.ParseID(s)
	if err != nil {
		return err
	}
	*v = HostID(id)
	return nil
}

// HostsRemoveInput is hosts.remove's input.
type HostsRemoveInput struct {
	ID *HostID `json:"id"`
}

// SessionAttachInput is session.attach's input.
type SessionAttachInput struct {
	SessionID SessionID `json:"session_id"`
}

// SessionDetachInput is session.detach's input.
type SessionDetachInput struct {
	SessionID SessionID `json:"session_id"`
}

// SessionAttachAllEventScope is which events an attach_all or bootstrap
// subscribes to: all or session.
type SessionAttachAllEventScope string

// SessionAttachAllInput is session.attach_all's input.
type SessionAttachAllInput struct {
	EventScope SessionAttachAllEventScope `json:"event_scope"`
}

// SessionBootstrapDataTicketKind asks session.bootstrap for data tickets of
// one kind.
type SessionBootstrapDataTicketKind struct {
	CreatorName string `json:"creator_name"`
	DataRefID   string `json:"data_ref_id"`
	Subprotocol string `json:"subprotocol,omitempty"`
}

// SessionBootstrapInput is session.bootstrap's input.
type SessionBootstrapInput struct {
	EventScope         SessionAttachAllEventScope       `json:"event_scope"`
	PreferredSessionID SessionID                        `json:"preferred_session_id"`
	AttachSessionIDs   *[]SessionID                     `json:"attach_session_ids"`
	DataTickets        []SessionBootstrapDataTicketKind `json:"data_tickets"`
}

// BlockCloseInput is block.close's input.
type BlockCloseInput struct {
	SessionID SessionID `json:"session_id"`
	BlockID   BlockID   `json:"block_id"`
	WindowID  WindowID  `json:"window_id"`
	KeepLast  bool      `json:"keep_last"`
	Undoable  bool      `json:"undoable"`
}
