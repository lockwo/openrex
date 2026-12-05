package rexcontrol

import (
	"encoding/json"
	"fmt"

	"github.com/lockwo/openrex/internal/apihistory"
)

// revisionTooLow refuses a method that a newer revision added. Rex names
// the request's own method, even for a block.method call whose block
// method is the one that is too new.
func revisionTooLow(method string, at, rev int) wireError {
	return wireError{"revision_too_low", fmt.Sprintf("method %q needs API revision %d, but this connection uses revision %d (the server supports %d to %d)", method, at, rev, apihistory.Min(), apihistory.Current()), 400}
}

// downgradePayload translates a result for name to the connection's
// revision.
func downgradePayload(rev int, name string, v any) any {
	if v == nil || !apihistory.Affects(name, rev) {
		return v
	}
	b, err := json.Marshal(v)
	if err != nil {
		return v
	}
	out, err := apihistory.Downgrade(rev, name, b)
	if err != nil {
		return v
	}
	return json.RawMessage(out)
}

// downgradeEvent translates an event to the connection's revision, or
// returns nil for an event that revision doesn't have. A session_event is
// judged by the event inside it as well.
func downgradeEvent(rev int, v any) any {
	e, ok := v.(serverEvent)
	if !ok || rev >= apihistory.Current() {
		return v
	}
	if !apihistory.Exists(e.Type, rev) {
		return nil
	}
	if e.Type == "session_event" {
		var inner sessionEvent
		if json.Unmarshal(e.Payload, &inner) == nil {
			if !apihistory.Exists(inner.Event.Type, rev) {
				return nil
			}
			if apihistory.Affects(inner.Event.Type, rev) {
				if out, err := apihistory.Downgrade(rev, inner.Event.Type, inner.Event.Payload); err == nil {
					inner.Event.Payload = out
					if b, err := json.Marshal(inner); err == nil {
						e.Payload = b
					}
				}
			}
		}
	}
	if apihistory.Affects(e.Type, rev) {
		if out, err := apihistory.Downgrade(rev, e.Type, e.Payload); err == nil {
			e.Payload = out
		}
	}
	return e
}
