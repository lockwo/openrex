// Package status implements terminal-scoped records for OSC 7501. A Tracker
// belongs to one PTY and must be accessed under that PTY's lock.
package status

import (
	"bytes"
	"encoding/base64"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const maxRecords = 256

type Record struct {
	State    string `json:"state"`
	ID       string `json:"id,omitempty"`
	App      string `json:"app,omitempty"`
	Kind     string `json:"kind,omitempty"`
	Title    string `json:"title,omitempty"`
	Msg      string `json:"msg,omitempty"`
	Progress *int   `json:"progress,omitempty"`
	serial   uint64
	// Updated is when the report arrived. OwnerPID and OwnerName name the
	// terminal's foreground process then, when Stamp could tell.
	Updated   time.Time `json:"-"`
	OwnerPID  int       `json:"-"`
	OwnerName string    `json:"-"`
	// Effective is EffectiveApp when the record was reported.
	Effective string `json:"-"`
}
type Tracker struct {
	mode    uint8
	buf     []byte
	records map[string]Record
	serial  uint64
	// changes lists the reports and removals since TakeChanges, in order.
	changes []Change
}

// Change is one report, with the record it set, or the removal of records
// for one reason.
type Change struct {
	Record  *Record  // a report
	Removed []string // a removal
	Reason  string
}

// TakeChanges returns, and forgets, the changes since it was last called.
func (t *Tracker) TakeChanges() []Change {
	c := t.changes
	t.changes = nil
	return c
}

func (t *Tracker) remove(id, reason string) {
	delete(t.records, id)
	t.serial++
	if n := len(t.changes); n > 0 && t.changes[n-1].Record == nil && t.changes[n-1].Reason == reason {
		t.changes[n-1].Removed = append(t.changes[n-1].Removed, id)
		return
	}
	t.changes = append(t.changes, Change{Removed: []string{id}, Reason: reason})
}

// EffectiveApp is the app of the record or of its nearest ancestor that
// names one.
func (t *Tracker) EffectiveApp(id string) string {
	for {
		if app := t.records[id].App; app != "" || id == "" {
			return app
		}
		if n := strings.LastIndexByte(id, '/'); n >= 0 {
			id = id[:n]
		} else {
			id = ""
		}
	}
}

func (t *Tracker) Revision() uint64 { return t.serial }

const (
	ground = iota
	escape
	osc
	oscEscape
	discardOSC
	discardOSCEscape
	otherString
	otherEscape
)

// Feed consumes arbitrary fragments (including half an ST). Returns the number
// of feature queries, which the server's Ghostty screen answers.
func (t *Tracker) Feed(p []byte) (queries int) {
	for len(p) > 0 {
		if t.mode == ground {
			n := bytes.IndexByte(p, 27)
			if n < 0 {
				break
			}
			t.mode = escape
			p = p[n+1:]
			continue
		}
		c := p[0]
		p = p[1:]
		if c == 0x18 || c == 0x1a {
			t.mode = ground
			continue
		}
		switch t.mode {
		case escape:
			switch c {
			case ']':
				t.buf = t.buf[:0]
				t.mode = osc
			case 'P', 'X', '^', '_':
				t.mode = otherString
			case 'c':
				if len(t.records) > 0 {
					clear(t.records)
					t.serial++
				}
				t.mode = ground
			case 27:
			default:
				t.mode = ground
			}
		case osc:
			switch c {
			case 7:
				if t.report() {
					queries++
				}
				t.mode = ground
			case 27:
				t.mode = oscEscape
			default:
				if len(t.buf) >= 4093 {
					t.mode = discardOSC
				} else {
					t.buf = append(t.buf, c)
				}
			}
		case oscEscape:
			if c == '\\' {
				if len(t.buf) <= 4092 && t.report() {
					queries++
				}
				t.mode = ground
			} else if c != 27 {
				t.mode = discardOSC
			}
		case discardOSC, otherString:
			if c == 27 {
				if t.mode == discardOSC {
					t.mode = discardOSCEscape
				} else {
					t.mode = otherEscape
				}
			} else if c == 7 && t.mode == discardOSC {
				t.mode = ground
			}
		case discardOSCEscape, otherEscape:
			if c == '\\' {
				t.mode = ground
			} else if c != 27 {
				if t.mode == otherEscape {
					t.mode = otherString
				} else {
					t.mode = discardOSC
				}
			}
		}
	}
	return queries
}
func token(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !alnum(c) && !strings.ContainsRune("_.+-", rune(c)) {
			return false
		}
	}
	return true
}
func alnum(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' }
func text(s string, max int) (string, bool) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(s)
	}
	if err != nil || len(b) > max || !utf8.Valid(b) {
		return "", false
	}
	v := string(b)
	if strings.IndexFunc(v, unicode.IsControl) >= 0 {
		return "", false
	}
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, v), true
}
func (t *Tracker) report() bool {
	if bytes.HasPrefix(t.buf, []byte("133;A")) && (len(t.buf) == 5 || t.buf[5] == ';') {
		t.Prompt()
		return false
	}
	body, ok := bytes.CutPrefix(t.buf, []byte("7501;"))
	if !ok {
		return false
	}
	if bytes.Equal(body, []byte("?")) {
		return true
	}
	fields := map[string]string{}
	for pair := range strings.SplitSeq(string(body), ":") {
		k, v, ok := strings.Cut(pair, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(k) > 16 {
			return false
		}
		if !ok || k == "" || strings.IndexFunc(k, func(r rune) bool { return r < 'a' || r > 'z' }) >= 0 {
			continue
		}
		if strings.IndexFunc(v, func(r rune) bool { return r > 127 || !alnum(byte(r)) && !strings.ContainsRune("_.,+/=-", r) }) >= 0 {
			continue
		}
		switch k {
		case "id":
			if len(v) > 128 || strings.Count(v, "/") >= 8 {
				return false
			}
			for segment := range strings.SplitSeq(v, "/") {
				if !token(segment) {
					return false
				}
			}
		case "msg":
			if len(v) > 2732 {
				return false
			}
		case "title":
			if len(v) > 256 {
				return false
			}
		case "app":
			if len(v) > 32 {
				return false
			}
		}
		fields[k] = v
	}
	r := Record{ID: fields["id"], State: fields["state"]}
	if r.State != "clear" && rank(r.State) == 0 {
		return false
	}
	if token(fields["app"]) {
		r.App = fields["app"]
	}
	if r.Title, ok = text(fields["title"], 192); !ok {
		return false
	}
	if r.Msg, ok = text(fields["msg"], 2048); !ok {
		return false
	}
	if r.State == "clear" {
		for k := range t.records {
			if r.ID == "" || k == r.ID || strings.HasPrefix(k, r.ID+"/") {
				t.remove(k, "clear")
			}
		}
		return false
	}
	if r.State == "blocked" {
		switch fields["kind"] {
		case "permission", "question", "auth":
			r.Kind = fields["kind"]
		}
	}
	if r.State == "blocked" || r.State == "working" {
		s := fields["progress"]
		if s != "" && strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' }) < 0 {
			if n, err := strconv.Atoi(s); err == nil && n <= 100 {
				r.Progress = &n
			}
		}
	}
	if t.records == nil {
		t.records = make(map[string]Record)
	}
	if _, exists := t.records[r.ID]; !exists && len(t.records) >= maxRecords {
		var oldest Record
		for _, entry := range t.records {
			if oldest.serial == 0 || entry.serial < oldest.serial {
				oldest = entry
			}
		}
		delete(t.records, oldest.ID)
	}
	t.serial++
	r.serial = t.serial
	r.Updated = time.Now()
	t.records[r.ID] = r
	r.Effective = t.EffectiveApp(r.ID)
	c := r
	t.changes = append(t.changes, Change{Record: &c, Reason: "report"})
	return false
}
func rank(state string) int {
	switch state {
	case "blocked":
		return 5
	case "error":
		return 4
	case "working":
		return 3
	case "done":
		return 2
	case "idle":
		return 1
	}
	return 0
}

// Prompt drops transient records both on shell integration's next prompt and
// on child exit. Completed and failed work remain visible until cleared.
func (t *Tracker) Prompt() { t.Drop("prompt") }

// Drop removes working and blocked records for reason, such as the
// program's exit.
func (t *Tracker) Drop(reason string) {
	for id, r := range t.records {
		if r.State == "working" || r.State == "blocked" {
			t.remove(id, reason)
		}
	}
}
func (t *Tracker) Active() *Record {
	var best Record
	for _, r := range t.records {
		if rank(r.State) > rank(best.State) || r.State == best.State && r.serial > best.serial {
			best = r
		}
	}
	if best.State == "" {
		return nil
	}
	for id := best.ID; best.App == "" && id != ""; {
		if n := strings.LastIndexByte(id, '/'); n >= 0 {
			id = id[:n]
		} else {
			id = ""
		}
		best.App = t.records[id].App
	}
	return &best
}

// Stamp names pid, the foreground process, as the owner of the records
// reported after revision.
func (t *Tracker) Stamp(revision uint64, pid int, name string) {
	for _, c := range t.changes {
		if c.Record != nil && c.Record.serial > revision {
			c.Record.OwnerPID, c.Record.OwnerName = pid, name
		}
	}
	for id, r := range t.records {
		if r.serial > revision {
			r.OwnerPID, r.OwnerName = pid, name
			t.records[id] = r
		}
	}
}

// Records lists every record sorted by ID, so the root record comes first
// and each parent before its children.
func (t *Tracker) Records() []Record {
	out := make([]Record, 0, len(t.records))
	for _, r := range t.records {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
