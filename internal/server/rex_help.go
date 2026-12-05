package server

import (
	_ "embed"
	"encoding/json"
	"strings"
)

// rexHelpAllMethods is help.all's methods as the revision-31 server
// describes them to a control connection.
//
//go:embed rex_help_all.json
var rexHelpAllMethods []byte

// HelpAllInput names help.all's input in decoding errors.
type HelpAllInput struct{}

// RexHelpAll answers help.all on a control connection.
func RexHelpAll(raw json.RawMessage) (any, error) {
	if err := rexNetapiStruct("help.all", raw, &HelpAllInput{}); err != nil {
		return nil, err
	}
	return struct {
		Methods    json.RawMessage `json:"methods"`
		BlockTypes any             `json:"block_types"`
	}{rexHelpAllMethods, blockTypes()}, nil
}

type rpcMethod struct {
	name, description, fields string
	connection                bool
}

// List only callable methods. A field ending in ? is optional. Nested argument
// validation is performed by the same decoders used by both transports.
var catalog = []rpcMethod{
	{"block.close", "Close a terminal block. With undoable, hold it for a minute so the caller can undo.", "session_id block_id? window_id? keep_last?:boolean undoable?:boolean", false},
	{"block.event", "Deliver a key or paste to a terminal.", "session_id block_id event:object", false},
	{"block.method", "Call a method offered by a terminal block.", "session_id block_id method args?:object", false},
	{"block_creator.list", "List the kinds of block the server can create, with their options and methods.", "", false},
	{"client.action", "Perform an action from the configuration file or a block method, as this client.", "action args?:object origin? session_id? block_id? servers?:null|array server?", false},
	{"client.inspect", "Inspect a connected client and the actions it declared.", "client_id", false},
	{"client.key", "Deliver a key to the focused or specified block.", "session_id block_id? key:object", false},
	{"client.keymap", "Get what each key does for this client: its own layers stacked around the configuration file and its scripts.", "actions?:null|array server_actions? defaults?:null|array overrides?:null|array", false},
	{"client.list", "List connected control clients.", "kinds?:array", true},
	{"client.perform", "Ask another client to perform one of its actions and wait for its answer.", "client_id action args?:object origin? session_id? block_id? timeout_ms?:integer", false},
	{"client.reply", "Answer a client_call_requested or client_perform_requested event.", "call_id result?:any error?:null|object", false},
	{"client.set_label", "Set a control client's label.", "client_id? label", true},
	{"client.set_script", "Load Lua scripts for this client, replacing any it loaded before.", "scripts:null|array", false},
	{"client.undo_close", "Reopen the calling client's most recent close that can still be undone.", "", false},
	{"data.connect", "Get a single-use ticket for an attached block's data stream.", "session_id block_id data_ref_id subprotocol?", true},
	{"focus_history.reverse", "Step back through the focus changes the calling principal made.", "session_id? not_session_id? window_id? not_window_id? cursor?:integer", false},
	{"help.all", "Describe supported methods on this connection.", "", false},
	{"hosts.list", "List the server's hosts: the other Rex servers you connect to by label.", "", false},
	{"hosts.put", "Add a host to the server's host list, or replace the host with the same ID.", "host:object", false},
	{"hosts.remove", "Remove a host from the server's host list.", "id", false},
	{"server.apple.grant_file_access", "Let the server, and every program it runs, read files a Mac app was given.", "files:null|array", false},
	{"server.apple.privacy_status", "Report the macOS privacy permissions the server and its programs have.", "", false},
	{"server.config_reload", "Reload the configuration file and tell every client to fetch its keymap again.", "", false},
	{"server.pairing.close", "Stop new devices from asking to pair. Paired devices stay paired.", "", false},
	{"server.pairing.confirm", "Pair the device that asked to pair, once it shows the same code.", "device_id", false},
	{"server.pairing.open", "Let one new device ask to pair with the server, and get the pairing link to show it.", "name?", false},
	{"server.pairing.reject", "Turn away the device that asked to pair.", "device_id", false},
	{"server.pairing.remove", "Unpair a device, so that it can no longer reach the server.", "device_id", false},
	{"server.status", "Read the server instance and session count.", "", true},
	{"server.stop", "Shut the server down, or with if_idle, only if nothing is using it.", "if_idle?:boolean", false},
	{"server.tailscale.disable", "Turn off built-in Tailscale, keeping its sign-in for the next enable.", "", false},
	{"server.tailscale.enable", "Turn on built-in Tailscale so devices on your tailnet can reach the server.", "hostname? allow_tailnet_members:boolean auth_key? advertise_tags?:null|array control_url?", false},
	{"server.tailscale.login", "Ask Tailscale for a sign-in link for the server's Tailscale device.", "", false},
	{"server.tailscale.logout", "Sign the server out of Tailscale and turn off built-in Tailscale.", "", false},
	{"server.tailscale.rename", "Change the server's Tailscale device name without signing in again.", "hostname", false},
	{"server.version", "Read the implementation version and platform.", "", false},
	{"server.whoami", "Identify the local account on this control connection.", "", true},
	{"session.attach", "Subscribe to a session and read its current view.", "session_id", true},
	{"session.attach_all", "List sessions and subscribe to server-wide session events.", "event_scope", true},
	{"session.bootstrap", "List sessions, attach and issue data tickets for visible blocks.", "event_scope preferred_session_id? attach_session_ids?:array data_tickets?:array", true},
	{"session.close_layer", "Close a floating layer with all of its blocks.", "session_id layer_id:string|null", false},
	{"session.close_window", "Close a window and its terminal blocks. With undoable, hold them for a minute so the caller can undo.", "session_id window_id?:string|null undoable?:boolean", false},
	{"session.create", "Create a session with zero or one initial shell window.", "label? initial_windows?:array", false},
	{"session.describe_block", "Describe a block and the methods it offers.", "session_id block_id", false},
	{"session.destroy", "Terminate a session and its blocks. With undoable, hide it for a minute so the caller can undo.", "session_id undoable?:boolean", false},
	{"session.detach", "Unsubscribe from a session.", "session_id", true},
	{"session.detach_block", "Take a block out of its window without closing it.", "session_id block_id:string|null", false},
	{"session.disown_block", "Give up the calling client's claim on blocks.", "session_id block_ids?:array|null", true},
	{"session.float_block", "Lift a block out of its window's tiled layout into a new floating layer.", "session_id block_id:string|null bounds:array|object", false},
	{"session.focus_block", "Focus a pane and activate its window.", "session_id block_id:string|null", false},
	{"session.focus_direction", "Focus a pane in a spatial direction.", "session_id direction wrap?:boolean", false},
	{"session.focus_next_pane", "Focus the next pane in layout order.", "session_id wrap?:boolean", false},
	{"session.focus_next_window", "Activate the next window.", "session_id wrap?:boolean", false},
	{"session.focus_previous_pane", "Focus the previous pane in layout order.", "session_id wrap?:boolean", false},
	{"session.focus_previous_window", "Activate the previous window.", "session_id wrap?:boolean", false},
	{"session.focus_window", "Activate a window and its focused pane.", "session_id window_id:string|null", false},
	{"session.help", "Describe the methods this session accepts and the methods its blocks provide.", "session_id", false},
	{"session.list", "List session IDs and labels.", "", false},
	{"session.list_blocks", "List every block in the session, including detached blocks.", "session_id", false},
	{"session.list_clients", "List control clients attached to a session.", "session_id", true},
	{"session.lower_layer", "Send a floating layer to the back, or just under another one.", "session_id layer_id:string|null relative_layer_id?:string|null", false},
	{"session.move", "Move a session to another place in the order that session.list returns.", "session_id before_session_id?:string|null", false},
	{"session.move_block", "Move a block, or place a detached one, beside another.", "session_id block_id:string|null anchor_block_id:string|null direction?:string|null side?:string|null ratio?:number", false},
	{"session.move_window", "Move a window before another or to the end.", "session_id window_id:string|null before_window_id?:string|null", false},
	{"session.new_block", "Create a block without placing it in a window.", "session_id flavor options?:object label? idempotency_key?", false},
	{"session.new_layer", "Start blocks in a new floating layer in front of a window.", "session_id window_id?:string|null bounds:array|object layout:null|object focus?:boolean idempotency_key?", false},
	{"session.new_split", "Place a terminal before or after an anchor.", "session_id layout:object anchor_id? window_id? direction side? ratio?:number focus?:boolean", false},
	{"session.new_window", "Add a window containing a terminal.", "session_id layout:object window_label? focus?:boolean", false},
	{"session.own_block", "Claim blocks for the calling client, at once or once their owner lets go.", "session_id block_ids?:array|null mode?", true},
	{"session.raise_layer", "Bring a floating layer to the front, or just over another one.", "session_id layer_id:string|null relative_layer_id?:string|null", false},
	{"session.resize_layer", "Move or resize a floating layer within its window.", "session_id layer_id:string|null bounds:array|object", false},
	{"session.resize_pane", "Move the divider between two blocks.", "session_id before_block_id after_block_id direction ratio:number", false},
	{"session.set_block_label", "Rename a terminal block.", "session_id block_id label", false},
	{"session.set_label", "Rename a session.", "session_id label", false},
	{"session.set_layer_state", "Minimize a floating layer or restore it, optionally focusing it.", "session_id layer_id:string|null state focus?:boolean", false},
	{"session.set_window_label", "Rename a window.", "session_id window_id label", false},
	{"session.swap_blocks", "Swap the places of two blocks.", "session_id block_id:string|null other_block_id:string|null", false},
	{"session.transfer_window", "Move a live window to another session.", "session_id window_id to_session_id before_window_id?:null|string focus?:null|boolean", false},
	{"session.view", "Read the active window, layout and blocks of a session.", "session_id", false},
	{"session.zoom_block", "Zoom a block to fill its window, or undo the zoom.", "session_id block_id?:string|null window_id?:string|null zoom?:null|boolean", false},
	{"target.complete", "List the labels, window positions, and short IDs that start with a prefix.", "kinds:array prefix context?:object scope?:object", false},
	{"target.resolve", "Resolve scoped IDs, labels and suffixes.", "kinds:array queries:array scope?:object", false},
}

func describeRPC(m rpcMethod) map[string]any {
	type object = map[string]any
	args := []string{}
	required := []string{}
	props := object{}
	for _, field := range strings.Fields(m.fields) {
		name, typ, _ := strings.Cut(field, ":")
		if typ == "" {
			typ = "string"
		}
		args = append(args, name)
		key := strings.TrimSuffix(name, "?")
		if key == name {
			required = append(required, key)
		}
		prop := object{"type": typ}
		if left, right, ok := strings.Cut(typ, "|"); ok {
			prop["type"] = []string{left, right}
		}
		if typ == "any" {
			prop = object{}
		}
		if m.name == "session.focus_direction" && key == "direction" {
			prop["enum"] = []string{"left", "right", "up", "down"}
		}
		props[key] = prop
	}
	in := object{"type": "object", "additionalProperties": false, "properties": props}
	if len(required) > 0 {
		in["required"] = required
	}
	out := object{"type": "object"}
	if strings.HasPrefix(m.name, "session.focus_") || m.name == "session.move_window" || m.name == "session.close_window" || m.name == "session.transfer_window" {
		revision := object{"type": "integer", "minimum": 0}
		names, fields := []string{"revision"}, object{"revision": revision}
		if m.name == "session.transfer_window" {
			names, fields["to_revision"] = append(names, "to_revision"), revision
		}
		out["required"], out["properties"], out["additionalProperties"] = names, fields, false
	}
	return object{"name": m.name, "description": m.description, "arguments": args, "invoke": map[string]string{"method": m.name}, "input_schema": in, "output_schema": out}
}

// RexHelp reports, to stateless HTTP callers, the native methods they can
// call and the terminal block descriptors. They cannot attach or act as
// persistent peers.
func RexHelp() map[string]any {
	type object = map[string]any
	methods := make([]object, 0, len(catalog))
	for _, m := range catalog {
		if !m.connection {
			methods = append(methods, describeRPC(m))
		}
	}
	return object{"methods": methods, "block_types": blockTypes()}
}

// RexHelpDocument is the help document a control listener serves at
// /api/help, as Rex's does: the HTTP paths, then help.all's methods and
// block types, and the llms.txt and llms.html pages.
func RexHelpDocument() any {
	type paths struct {
		Help    string `json:"help_path"`
		Control string `json:"control_path"`
		Data    string `json:"data_path"`
		Text    string `json:"llms_txt_path"`
		HTML    string `json:"llms_html_path"`
	}
	return struct {
		HTTP       paths           `json:"http"`
		Methods    json.RawMessage `json:"methods"`
		BlockTypes any             `json:"block_types"`
	}{paths{"/api/help", "/api/control", "/api/data", "/llms.txt", "/llms.html"}, rexHelpAllMethods, blockTypes()}
}
