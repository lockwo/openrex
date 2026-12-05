package hosts

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/google/uuid"
)

// declaredSpace names the IDs of declared hosts that leave out an id, so a
// label always gets the same ID, on every server.
var declaredSpace = uuid.MustParse("f010ab82-b188-44a3-9bfb-05af56ce48d0")

// DeclaredID is the ID of a declared host without an id member.
func DeclaredID(label string) string {
	return "host:" + uuid.NewSHA1(declaredSpace, []byte(strings.ToLower(label))).String()
}

// Declared is a host the configuration file declares. ID is empty when the
// declaration leaves it out.
type Declared struct {
	Label, ID, Icon string
	Endpoints       []string
	Source          string
}

// Diagnostic is a warning about a declared host.
type Diagnostic struct {
	Severity string `json:"severity"`
	Source   string `json:"source,omitempty"`
	Message  string `json:"message"`
}

// View is the host list a server shows: its stored hosts, and the declared
// hosts that no stored host replaces, hides or shadows.
type View struct {
	Hosts       []*Record
	Diagnostics []Diagnostic
	// declared holds every declaration that survived the checks among
	// declarations, by ID, whether or not it is shown.
	declared map[string]*Record
}

func source(r *Record) string {
	var s string
	if raw := r.Get("source"); raw != nil {
		_ = json.Unmarshal(raw, &s)
	}
	return s
}

func firstEndpoint(r *Record) string {
	if len(r.Endpoints) > 0 {
		return r.Endpoints[0]
	}
	return ""
}

// labelTaken is the conflict a host meets when another host has its label.
func labelTaken(other *Record) string {
	if src := source(other); src != "" {
		return fmt.Sprintf("the label %q is already used by the host at %s declared at %s", other.Label, firstEndpoint(other), src)
	}
	return fmt.Sprintf("the label %q is already used by the host at %s", other.Label, firstEndpoint(other))
}

// Merge combines declarations with the stored hosts and removals. Among
// declarations, a repeated id or label keeps the first; a stored host takes
// the place of the declaration with its ID, a removal hides it, and a stored
// host's label shadows a declaration that uses it.
func Merge(declared []Declared, stored []*Record, removed map[string]bool) View {
	v := View{Hosts: append([]*Record(nil), stored...), declared: map[string]*Record{}}
	warn := func(src, format string, a ...any) {
		v.Diagnostics = append(v.Diagnostics, Diagnostic{"warning", src, fmt.Sprintf(format, a...)})
	}
	explicit := map[string]string{}
	labels := map[string]*Record{}
	var pass []*Record
	for _, d := range declared {
		id := d.ID
		if id != "" {
			if at, dup := explicit[id]; dup {
				warn(d.Source, "%q is already set at %s, so this entry at %s is ignored", id, at, d.Source)
				continue
			}
			explicit[id] = d.Source
		} else {
			id = DeclaredID(d.Label)
		}
		r := &Record{ID: id, Label: d.Label, Endpoints: d.Endpoints}
		r.Set("id", id)
		r.Set("label", d.Label)
		r.Set("endpoints", d.Endpoints)
		if d.Icon != "" {
			r.Set("icon", d.Icon)
		}
		r.Set("source", d.Source)
		if err := r.Validate(); err != nil {
			warn(d.Source, "host %q is ignored: %v", d.Label, err)
			continue
		}
		if other := labels[strings.ToLower(d.Label)]; other != nil {
			warn(d.Source, "%s", labelTaken(other))
			continue
		}
		if other := v.declared[id]; other != nil {
			warn(d.Source, "%q is already set at %s, so this entry at %s is ignored", id, source(other), d.Source)
			continue
		}
		labels[strings.ToLower(d.Label)] = r
		v.declared[id] = r
		pass = append(pass, r)
	}
	ids := map[string]bool{}
	storedLabels := map[string]*Record{}
	for _, r := range stored {
		ids[r.ID] = true
		storedLabels[strings.ToLower(r.Label)] = r
	}
	for _, r := range pass {
		if removed[r.ID] || ids[r.ID] {
			continue
		}
		if other := storedLabels[strings.ToLower(r.Label)]; other != nil {
			warn(source(r), "the label %q is already used by the host at %s, which was stored through the API", other.Label, firstEndpoint(other))
			continue
		}
		v.Hosts = append(v.Hosts, r)
	}
	return v
}

// shown reports whether a declaration with id is in the list.
func (v View) shown(id string) bool {
	for _, r := range v.Hosts {
		if r.ID == id && source(r) != "" {
			return true
		}
	}
	return false
}
