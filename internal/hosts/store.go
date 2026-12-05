package hosts

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// MaxFile bounds the stored file, which is room for thousands of hosts.
const MaxFile = 1 << 20

const fileName = "hosts/everywhere.json"

// Error carries the HTTP status a failure maps to.
type Error struct {
	Status int
	Text   string
}

func (e *Error) Error() string   { return e.Text }
func (e *Error) StatusCode() int { return e.Status }

func conflict(format string, values ...any) error {
	return &Error{409, fmt.Sprintf(format, values...)}
}

// Store keeps the host list in one file below a server's state directory,
// read again on every call so a hand edit takes effect at once.
type Store struct {
	mu   sync.Mutex
	path string
}

// NewStore keeps hosts below dir, the server's state directory.
func NewStore(dir string) *Store {
	return &Store{path: filepath.Join(dir, "overlay", filepath.FromSlash(fileName))}
}

// file is the stored file: the hosts added through the API, and the IDs of
// declared hosts that hosts.remove hid.
type file struct {
	entries  []*Record
	removals []string
}

func (f file) merge(declared []Declared) View {
	removed := make(map[string]bool, len(f.removals))
	for _, id := range f.removals {
		removed[id] = true
	}
	return Merge(declared, f.entries, removed)
}

func (s *Store) read() (file, error) {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return file{}, nil
	}
	if err != nil {
		return file{}, err
	}
	var raw struct {
		Version  int               `json:"version"`
		Entries  []json.RawMessage `json:"entries"`
		Removals []struct {
			ID string `json:"id"`
		} `json:"removals"`
	}
	if b = bytes.TrimSpace(b); len(b) == 0 || b[0] != '{' || json.Unmarshal(b, &raw) != nil {
		return file{}, conflict("%s is not a JSON object", fileName)
	}
	if raw.Version != 1 {
		return file{}, conflict("%s has version %d, but this Rex reads only version 1, so a newer Rex probably wrote it", fileName, raw.Version)
	}
	f := file{entries: make([]*Record, 0, len(raw.Entries))}
	for i, entry := range raw.Entries {
		r, err := DecodeRecord(entry)
		if err != nil {
			return file{}, conflict("invalid stored host record: %s: entries[%d]: %v", fileName, i, err)
		}
		if r.ID == "" {
			return file{}, conflict("invalid stored host record: %s: entries[%d] has no id", fileName, i)
		}
		f.entries = append(f.entries, r)
	}
	for i, removal := range raw.Removals {
		id, err := ParseID(removal.ID)
		if err == nil && id == "" {
			err = errors.New("has no id")
		}
		if err != nil {
			return file{}, conflict("invalid stored host removal: %s: removals[%d]: %v", fileName, i, err)
		}
		f.removals = append(f.removals, id)
	}
	return f, nil
}

func (f file) encode() ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("{\n  \"version\": 1,\n  \"entries\": [")
	for i, r := range f.entries {
		if i > 0 {
			b.WriteByte(',')
		}
		line, err := r.MarshalJSON()
		if err != nil {
			return nil, err
		}
		b.WriteString("\n    ")
		b.Write(line)
	}
	if len(f.entries) > 0 {
		b.WriteString("\n  ")
	}
	b.WriteString("]")
	if len(f.removals) > 0 {
		b.WriteString(",\n  \"removals\": [")
		for i, id := range f.removals {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, "\n    {\"id\":%q}", id)
		}
		b.WriteString("\n  ]")
	}
	b.WriteString("\n}\n")
	return b.Bytes(), nil
}

// EncodeFile writes hosts and removals in the stored file's layout, which
// the CLI also uses for what it keeps of a home's hosts.
func EncodeFile(entries []*Record, removals []string) ([]byte, error) {
	return file{entries, removals}.encode()
}

func (s *Store) write(f file) error {
	b, err := f.encode()
	if err != nil {
		return err
	}
	if len(b) > MaxFile {
		return &Error{413, fmt.Sprintf("%s would be %d bytes, which is more than the limit of %d", fileName, len(b), MaxFile)}
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".everywhere-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(b); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}

// Sorted orders hosts by label, ignoring case, then by ID.
func Sorted(list []*Record) []*Record {
	out := slices.Clone(list)
	slices.SortStableFunc(out, func(a, b *Record) int {
		if c := strings.Compare(strings.ToLower(a.Label), strings.ToLower(b.Label)); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// Listing is the sorted host list as JSON and the hash that identifies it.
func Listing(list []*Record) (json.RawMessage, string, error) {
	sorted := Sorted(list)
	if sorted == nil {
		sorted = []*Record{}
	}
	b, err := json.Marshal(sorted)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(b)
	return b, hex.EncodeToString(sum[:]), nil
}

// List is the host list: stored hosts merged with declared.
func (s *Store) List(declared []Declared) (View, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return View{}, err
	}
	return f.merge(declared), nil
}

// Put stores rec, replacing the host with the same ID, and reports the list
// after the call. An unchanged host leaves the file alone. Putting a
// declared host's ID stores a host in its place, and brings back a removed
// one.
func (s *Store) Put(rec *Record, declared []Declared, now time.Time) (stored *Record, view View, changed bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return nil, View{}, false, err
	}
	rec = rec.Clone()
	rec.Delete("source")
	if rec.ID == "" {
		rec.ID = NewID()
	}
	rec.Set("id", rec.ID)
	view = f.merge(declared)
	for _, r := range view.Hosts {
		if r.ID != rec.ID && strings.EqualFold(r.Label, rec.Label) {
			return nil, View{}, false, conflict("%s", labelTaken(r))
		}
	}
	at := slices.IndexFunc(f.entries, func(r *Record) bool { return r.ID == rec.ID })
	if at >= 0 && sameIgnoringUpdate(f.entries[at], rec) {
		return f.entries[at], view, false, nil
	}
	rec.Set("updated_at", now.UTC())
	next := file{slices.Clone(f.entries), slices.DeleteFunc(slices.Clone(f.removals), func(id string) bool { return id == rec.ID })}
	if at >= 0 {
		next.entries[at] = rec
	} else {
		next.entries = append(next.entries, rec)
	}
	if err := s.write(next); err != nil {
		return nil, View{}, false, err
	}
	return rec, next.merge(declared), true, nil
}

// Remove drops the host with id from the list, reporting whether it was
// there. Removing a declared host, or a stored host in a declared host's
// place, records a removal that hides the declaration until a put brings it
// back.
func (s *Store) Remove(id string, declared []Declared) (removed bool, view View, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return false, View{}, err
	}
	view = f.merge(declared)
	if id == "" {
		return false, view, nil
	}
	next := file{slices.DeleteFunc(slices.Clone(f.entries), func(r *Record) bool { return r.ID == id }), f.removals}
	wasStored := len(next.entries) < len(f.entries)
	if !wasStored && !view.shown(id) {
		return false, view, nil
	}
	if _, isDeclared := view.declared[id]; isDeclared && !slices.Contains(f.removals, id) {
		next.removals = append(slices.Clone(f.removals), id)
	}
	if err := s.write(next); err != nil {
		return false, View{}, err
	}
	return true, next.merge(declared), nil
}
