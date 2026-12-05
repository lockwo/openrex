// Package apihistory holds Rex's control API history and translates
// messages between API revisions as Rex 1.0.1 does. history.json is
// generated from the reference Rex binary by `go run ./tools/rexgen
// apihistory`; never edit it by hand.
//
// A change at revision N applies to connections that use a revision below
// N. Requests from such a connection are upgraded through every newer
// change, oldest first. Responses and events going to it are downgraded
// through the same changes, newest first. A method or event added at
// revision N is refused to, or withheld from, connections below N.
package apihistory

import (
	_ "embed"
	"encoding/json"
	"fmt"
)

//go:embed history.json
var historyJSON []byte

// History is Rex's published API history.
type History struct {
	Current   int        `json:"current"`
	Min       int        `json:"min"`
	Revisions []Revision `json:"revisions"`
}

// Revision is one API revision: what it added and changed.
type Revision struct {
	Added   []string `json:"added,omitempty"`
	At      int      `json:"at"`
	Changes []Change `json:"changes,omitempty"`
	Doc     string   `json:"doc"`
	Notes   string   `json:"notes"`
}

// Change is one machine-readable change. A hide removes members at Paths
// from Name's messages in both directions. A rename moves From to To in
// requests and back in responses. A rewrite only documents a change in
// behavior: Rex attaches no translation to any of them.
type Change struct {
	Doc   string   `json:"doc,omitempty"`
	From  string   `json:"from,omitempty"`
	Kind  string   `json:"kind"`
	Name  string   `json:"name,omitempty"`
	Names []string `json:"names,omitempty"`
	Paths []string `json:"paths,omitempty"`
	To    string   `json:"to,omitempty"`
}

var (
	history History
	// added maps a method or event to the revision that added it.
	added = map[string]int{}
	// edits maps a message name to its translating changes, oldest first.
	edits = map[string][]edit{}
)

type edit struct {
	at     int
	change Change
}

func init() {
	if err := json.Unmarshal(historyJSON, &history); err != nil {
		panic("apihistory: " + err.Error())
	}
	for _, r := range history.Revisions {
		for _, name := range r.Added {
			added[name] = r.At
		}
		for _, c := range r.Changes {
			if c.Kind == "hide" || c.Kind == "rename" {
				edits[c.Name] = append(edits[c.Name], edit{r.At, c})
			}
		}
	}
}

// Current is the newest revision the server speaks.
func Current() int { return history.Current }

// Min is the oldest revision the server speaks.
func Min() int { return history.Min }

// Revisions returns the whole history.
func Revisions() History { return history }

// NoCommonRevision is the hello refusal when client and server share no
// revision. The server closes the connection with status 1008 and this as
// the reason.
type NoCommonRevision struct{ Low, High uint32 }

func (e NoCommonRevision) Error() string {
	side := "server"
	if int64(e.High) < int64(history.Min) {
		side = "client"
	}
	return fmt.Sprintf("no common API revision: server speaks %d to %d, client needs %d to %d; update the %s", history.Min, history.Current, e.Low, e.High, side)
}

// Negotiate picks the revision a connection uses from the hello's
// api_revision and api_min_revision, as Rex does: the newest revision both
// sides speak. A minimum above the client's revision counts as the
// client's revision.
func Negotiate(revision, minimum uint32) (int, error) {
	low := min(minimum, revision)
	if int64(low) > int64(history.Current) || int64(revision) < int64(history.Min) {
		return 0, NoCommonRevision{low, revision}
	}
	return int(min(int64(revision), int64(history.Current))), nil
}

// Since reports the revision that added a method or event, and whether a
// revision added it at all.
func Since(name string) (int, bool) {
	at, ok := added[name]
	return at, ok
}

// Exists reports whether name is available at the given revision.
func Exists(name string, revision int) bool {
	at, ok := added[name]
	return !ok || at <= revision
}

// Affects reports whether translating name's messages to or from the
// revision changes anything.
func Affects(name string, revision int) bool {
	list := edits[name]
	return len(list) > 0 && list[len(list)-1].at > revision
}

// ChangeError is a change that could not translate a message.
type ChangeError struct {
	At     int
	Change Change
	Err    error
}

func (e *ChangeError) Error() string {
	return fmt.Sprintf("compat: change at revision %d (%s): %v", e.At, describe(e.Change), e.Err)
}
func (e *ChangeError) Unwrap() error { return e.Err }

func describe(c Change) string {
	switch c.Kind {
	case "rename":
		return fmt.Sprintf("%s: renamed %s to %s", c.Name, c.From, c.To)
	}
	return c.Name + ": " + c.Kind
}

// Upgrade translates a request payload for name from the connection's
// revision to the current one.
func Upgrade(revision int, name string, payload json.RawMessage) (json.RawMessage, error) {
	for _, e := range edits[name] {
		if e.at <= revision {
			continue
		}
		out, err := apply(e.change, payload, true)
		if err != nil {
			return nil, &ChangeError{e.at, e.change, err}
		}
		payload = out
	}
	return payload, nil
}

// Downgrade translates a response or event payload for name from the
// current revision to the connection's.
func Downgrade(revision int, name string, payload json.RawMessage) (json.RawMessage, error) {
	list := edits[name]
	for i := len(list) - 1; i >= 0; i-- {
		e := list[i]
		if e.at <= revision {
			break
		}
		out, err := apply(e.change, payload, false)
		if err != nil {
			return nil, &ChangeError{e.at, e.change, err}
		}
		payload = out
	}
	return payload, nil
}

func apply(c Change, payload json.RawMessage, up bool) (json.RawMessage, error) {
	switch c.Kind {
	case "hide":
		for _, p := range c.Paths {
			out, err := editAt(payload, parsePath(p), func(m *members, key string) error {
				m.remove(key)
				return nil
			})
			if err != nil {
				return nil, err
			}
			payload = out
		}
		return payload, nil
	case "rename":
		from, to := c.From, c.To
		if !up {
			from, to = to, from
		}
		fp, tp := parsePath(from), parsePath(to)
		target := tp[len(tp)-1]
		return editAt(payload, fp, func(m *members, key string) error {
			i := m.index(key)
			if i < 0 {
				return nil
			}
			if m.index(target) >= 0 {
				return fmt.Errorf("jsonchange: cannot rename %s to %q: the object already has that member", from, target)
			}
			m.keys[i] = target
			return nil
		})
	}
	return payload, nil
}
