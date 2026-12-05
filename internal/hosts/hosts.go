// Package hosts keeps the server's host list: the other servers a user
// connects to by label. Records keep every field a client sent, in the order
// it sent them, so a newer client's fields survive a round trip.
package hosts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

// MaxLabel is the longest label, in characters.
const MaxLabel = 64

// Member is one field of a record, as raw JSON.
type Member struct {
	Key   string
	Value json.RawMessage
}

// Record is one host. ID, Label and Endpoints mirror the members of the same
// names. ID is canonical, or empty when the record has none.
type Record struct {
	Members   []Member
	ID        string
	Label     string
	Endpoints []string
}

func kind(raw json.RawMessage) string {
	switch raw[0] {
	case '"':
		return "string"
	case '{':
		return "object"
	case '[':
		return "array"
	case 't', 'f':
		return "boolean"
	case 'n':
		return "null"
	}
	return "number"
}

// ParseID returns a host ID in canonical form. A nil UUID reads as no ID.
func ParseID(s string) (string, error) {
	rest, ok := strings.CutPrefix(s, "host:")
	if !ok {
		return "", fmt.Errorf("host ID must start with \"host:\": %q", s)
	}
	u, err := uuid.Parse(rest)
	if err != nil {
		return "", fmt.Errorf("invalid host ID UUID: %w", err)
	}
	if u == uuid.Nil {
		return "", nil
	}
	return "host:" + u.String(), nil
}

// NewID returns a fresh, time-ordered host ID.
func NewID() string { return "host:" + uuid.Must(uuid.NewV7()).String() }

func typeError(raw json.RawMessage, goType, pointer string) error {
	return fmt.Errorf("json: cannot unmarshal JSON %s into Go %s within %q", kind(raw), goType, pointer)
}

// DecodeRecord reads a record object, checking the type of each field it
// knows and keeping the others as sent.
func DecodeRecord(raw json.RawMessage) (*Record, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, errors.New("jsontext: unexpected EOF")
	}
	if string(raw) == "null" {
		return nil, errors.New("EOF")
	}
	if raw[0] != '{' {
		return nil, fmt.Errorf("json: cannot unmarshal JSON %s into Go apitypes.HostRecord", kind(raw))
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if _, err := d.Token(); err != nil {
		return nil, err
	}
	r := &Record{}
	seen := map[string]bool{}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		key := t.(string)
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			return nil, err
		}
		if seen[key] {
			return nil, fmt.Errorf("jsontext: duplicate object member name %q", key)
		}
		seen[key] = true
		r.Members = append(r.Members, Member{key, v})
		if err := r.field(key, v); err != nil {
			return nil, err
		}
	}
	return r, nil
}

func (r *Record) field(key string, v json.RawMessage) error {
	null := v[0] == 'n'
	switch key {
	case "id":
		if null {
			return nil
		}
		var s string
		if json.Unmarshal(v, &s) != nil {
			return typeError(v, "apitypes.HostRecordID", "/id")
		}
		id, err := ParseID(s)
		if err != nil {
			return fmt.Errorf("%w: %v", typeError(v, "apitypes.HostRecordID", "/id"), err)
		}
		r.ID = id
	case "label", "icon", "host_id", "added_from", "source":
		var s string
		if !null && json.Unmarshal(v, &s) != nil {
			return typeError(v, "string", "/"+key)
		}
		if key == "label" {
			r.Label = s
		}
	case "updated_at":
		if null {
			return nil
		}
		var s string
		if json.Unmarshal(v, &s) != nil {
			return typeError(v, "time.Time", "/updated_at")
		}
		if _, err := time.Parse(time.RFC3339, s); err != nil {
			return fmt.Errorf("%w: %v", typeError(v, "time.Time", "/updated_at"), err)
		}
	case "endpoints":
		if null {
			return nil
		}
		var items []json.RawMessage
		if json.Unmarshal(v, &items) != nil {
			return typeError(v, "[]string", "/endpoints")
		}
		r.Endpoints = make([]string, len(items))
		for i, item := range items {
			if json.Unmarshal(item, &r.Endpoints[i]) != nil || item[0] == 'n' {
				return typeError(item, "string", fmt.Sprintf("/endpoints/%d", i))
			}
		}
	}
	return nil
}

// CheckLabel reports what is wrong with a label, without naming the field.
func CheckLabel(label string) error {
	switch {
	case label == "":
		return errors.New("is empty")
	case strings.TrimSpace(label) != label:
		return fmt.Errorf("%q has leading or trailing space", label)
	case utf8.RuneCountInString(label) > MaxLabel:
		return fmt.Errorf("is longer than %d characters", MaxLabel)
	}
	return nil
}

// Validate checks the label and endpoints, naming the field at fault.
func (r *Record) Validate() error {
	if err := CheckLabel(r.Label); err != nil {
		return fmt.Errorf("host record label: %w", err)
	}
	if len(r.Endpoints) == 0 {
		return errors.New("host record endpoints: is empty, but a host needs at least one endpoint")
	}
	for i, e := range r.Endpoints {
		if err := CheckEndpoint(e); err != nil {
			return fmt.Errorf("host record endpoints[%d]: %w", i, err)
		}
	}
	return nil
}

// Get returns a member's value, or nil.
func (r *Record) Get(key string) json.RawMessage {
	for _, m := range r.Members {
		if m.Key == key {
			return m.Value
		}
	}
	return nil
}

// Set replaces a member in place, or appends it.
func (r *Record) Set(key string, value any) {
	b, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	for i := range r.Members {
		if r.Members[i].Key == key {
			r.Members[i].Value = b
			return
		}
	}
	r.Members = append(r.Members, Member{key, b})
}

// Delete drops a member.
func (r *Record) Delete(key string) {
	for i, m := range r.Members {
		if m.Key == key {
			r.Members = append(r.Members[:i:i], r.Members[i+1:]...)
			return
		}
	}
}

// Clone copies the member list, which Set and Delete change.
func (r *Record) Clone() *Record {
	c := *r
	c.Members = append([]Member(nil), r.Members...)
	c.Endpoints = append([]string(nil), r.Endpoints...)
	return &c
}

// MarshalJSON writes the members in order, compacted, escaping HTML the way
// encoding/json does.
func (r *Record) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, m := range r.Members {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(m.Key)
		b.Write(k)
		b.WriteByte(':')
		var c bytes.Buffer
		if err := json.Compact(&c, m.Value); err != nil {
			return nil, err
		}
		json.HTMLEscape(&b, c.Bytes())
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// sameIgnoringUpdate reports whether two records hold the same fields with
// the same values, apart from updated_at.
func sameIgnoringUpdate(a, b *Record) bool {
	fields := func(r *Record) map[string]string {
		m := map[string]string{}
		for _, f := range r.Members {
			if f.Key != "updated_at" {
				var c bytes.Buffer
				_ = json.Compact(&c, f.Value)
				m[f.Key] = c.String()
			}
		}
		return m
	}
	fa, fb := fields(a), fields(b)
	if len(fa) != len(fb) {
		return false
	}
	for k, v := range fa {
		if w, ok := fb[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// CheckEndpoint accepts the server address forms of the -S option: an
// absolute socket path, a named pipe, a unix, http, https or ssh URL, or a
// host with an optional port.
func CheckEndpoint(s string) error {
	if s == "" {
		return errors.New("server endpoint is empty")
	}
	if strings.HasPrefix(strings.ToLower(s), "npipe:") || strings.HasPrefix(s, `\\.\pipe\`) {
		return checkPipe(s)
	}
	if s[0] == '/' {
		return nil
	}
	pathOrURL := fmt.Errorf("server endpoint %q must be an absolute path or unix/http(s) URL", s)
	var u *url.URL
	var err error
	if strings.Contains(s, "://") {
		if u, err = url.Parse(s); err != nil {
			return fmt.Errorf("parsing server endpoint %q: %w", s, err)
		}
		if u.Scheme == "ssh" {
			if u.Hostname() == "" {
				return fmt.Errorf("ssh endpoint %q must include a host", s)
			}
			if u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
				return fmt.Errorf("ssh endpoint %q must not include a query or fragment", s)
			}
			return nil
		}
	} else {
		if strings.Contains(s, "/") {
			return pathOrURL
		}
		if u, err = url.Parse("https://" + s); err != nil {
			return fmt.Errorf("parsing server endpoint %q: %w", s, err)
		}
		if strings.HasSuffix(u.Host, ":") {
			return pathOrURL
		}
	}
	if u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return fmt.Errorf("server endpoint %q must not include a query or fragment", s)
	}
	switch u.Scheme {
	case "unix":
		switch {
		case u.User != nil:
			return fmt.Errorf("server endpoint %q must not include user information", s)
		case u.Host != "":
			return fmt.Errorf("Unix server endpoint %q must not include a host", s)
		case !strings.HasPrefix(u.Path, "/"):
			return fmt.Errorf("Unix server endpoint %q must contain an absolute path", s)
		}
	case "http", "https":
		if _, set := u.User.Password(); set {
			return fmt.Errorf("server endpoint %q must not include a password", s)
		}
		if u.Hostname() == "" {
			return fmt.Errorf("server endpoint %q must include a host", s)
		}
	default:
		return fmt.Errorf("unsupported server endpoint scheme %q", u.Scheme)
	}
	return nil
}

func checkPipe(s string) error {
	name, ok := strings.CutPrefix(s, `\\.\pipe\`)
	if !ok {
		u, err := url.Parse(s)
		if err != nil {
			return fmt.Errorf("parsing server endpoint %q: %w", s, err)
		}
		if u.Host != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
			return fmt.Errorf("named pipe endpoint %q must not include a host, user information, a query, or a fragment", s)
		}
		if name, ok = strings.CutPrefix(u.Path, "//./pipe/"); !ok {
			return fmt.Errorf(`named pipe endpoint %q must use npipe:////./pipe/<name> or \\.\pipe\<name>`, s)
		}
	}
	if name == "" || strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("named pipe endpoint %q requires a non-empty name without separators", s)
	}
	return nil
}

// IsLocalSocket reports whether an endpoint names a Unix socket or a named
// pipe, which only work on the machine that has them.
func IsLocalSocket(s string) bool {
	l := strings.ToLower(s)
	return strings.HasPrefix(s, "/") || strings.HasPrefix(l, "unix:") || strings.HasPrefix(l, "npipe:") || strings.HasPrefix(s, `\\.\pipe\`)
}
