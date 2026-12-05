package resume

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// Store keeps, in private files of the server's state directory, the
// record each terminal would resume, independently of layout.json.
type Store struct{ state string }

// Saved is the record a restart of a terminal resumes. It holds no token
// and no command line to interpret: each argument stays separate.
type Saved struct {
	Version    int               `json:"version"`
	ID         string            `json:"id"`
	Block      string            `json:"block"`
	User       string            `json:"user"`
	Rule       string            `json:"rule"`
	Program    string            `json:"program"`
	Command    []string          `json:"command"`
	CWD        string            `json:"cwd"`
	CWDFromKey bool              `json:"cwd_from_key,omitempty"`
	Detected   bool              `json:"detected,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
}

const savedVersion = 1

func NewStore(state string) *Store {
	abs, err := filepath.Abs(state)
	if err != nil {
		return nil
	}
	return &Store{abs}
}

// Check the path from the root down. A private leaf does not protect a file
// reached through someone else's writable directory. Resolve each trusted
// symlink explicitly (notably /var on macOS), checking its target's parents.
func inspect(path string, private bool, links int) (string, os.FileInfo, bool) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || links > 16 {
		return "", nil, false
	}
	if parent := filepath.Dir(path); parent != path {
		dir, fi, ok := inspect(parent, false, links)
		if !ok || !fi.IsDir() {
			return "", nil, false
		}
		path = filepath.Join(dir, filepath.Base(path))
	}
	fi, err := os.Lstat(path)
	if err != nil || !safeNode(path, fi, private) {
		return "", nil, false
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		if private {
			return "", nil, false
		}
		target, err := os.Readlink(path)
		if err != nil {
			return "", nil, false
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(path), target)
		}
		return inspect(filepath.Clean(target), private, links+1)
	}
	return path, fi, true
}

func privateDir(path string) string {
	p, f, ok := inspect(path, true, 0)
	if !ok || !f.IsDir() {
		return ""
	}
	return p
}

// readPrivate decodes a private file that holds one JSON value, refusing
// members it does not know.
func readPrivate(path string, dst any, limit int64) bool {
	return readPrivateWith(path, dst, limit, true)
}

func readPrivateWith(path string, dst any, limit int64, strict bool) bool {
	// Caller has already checked the parent. Test regular-file status before
	// opening (a FIFO must never block a server), then verify the opened inode.
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || !safeNode(path, fi, true) || fi.Size() > limit {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(fi, opened) || !safeNode(path, opened, true) {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if strict {
		d.DisallowUnknownFields()
	}
	return d.Decode(dst) == nil && d.Decode(new(json.RawMessage)) == io.EOF
}

func (s *Store) path(block string) string {
	if s == nil {
		return ""
	}
	d := privateDir(s.state)
	if d == "" {
		return ""
	}
	h := sha256.Sum256([]byte(block))
	return filepath.Join(d, "resume-"+hex.EncodeToString(h[:])+".json")
}

func syncDir(path string) bool {
	// Windows doesn't implement FlushFileBuffers for directory handles.
	if runtime.GOOS == "windows" {
		return true
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return false
	}
	defer d.Close()
	return d.Sync() == nil
}

func forget(path string) bool {
	if path == "" {
		return false
	}
	err := os.Remove(path)
	return errors.Is(err, os.ErrNotExist) || err == nil && syncDir(path)
}

func writePrivate(path string, b []byte) bool {
	f, err := os.CreateTemp(filepath.Dir(path), ".resume-*")
	if err != nil {
		return false
	}
	defer os.Remove(f.Name())
	fi, err := f.Stat()
	_, werr := f.Write(b)
	ok := err == nil && werr == nil && safeNode(f.Name(), fi, true) && f.Sync() == nil
	if f.Close() != nil || !ok {
		return false
	}
	return os.Rename(f.Name(), path) == nil && syncDir(path)
}

// save replaces the saved record of a block. A nil record removes it, and
// either way a mark from an earlier restart goes away.
func (s *Store) save(block string, rec *Saved) {
	path := s.path(block)
	if path == "" {
		return
	}
	forget(path + ".tried")
	if rec == nil {
		forget(path)
		return
	}
	uid, ok := userID()
	if !ok {
		forget(path)
		return
	}
	var id [16]byte
	rand.Read(id[:])
	rec.Version, rec.ID, rec.Block, rec.User = savedVersion, hex.EncodeToString(id[:]), block, uid
	b, err := json.Marshal(rec)
	if err != nil || !writePrivate(path, b) {
		// A record that can't be saved must not leave an older one behind.
		forget(path)
	}
}

// Taken says what a restart found saved for a terminal.
type Taken int

const (
	// Nothing was saved.
	Nothing Taken = iota
	// Ready is a record to check against the rules.
	Ready
	// Tried is a record a restart already started once.
	Tried
	// Unknown is a record this server can't read, such as one a newer
	// version saved.
	Unknown
	// Off means this server may not resume programs at all.
	Off
)

// Take reads the record a block's restart resumes and marks it tried, so a
// crash before the terminal saves again does not run it twice.
func (s *Store) Take(block string) (*Saved, Taken) {
	path := s.path(block)
	if path == "" {
		return nil, Nothing
	}
	if _, err := os.Lstat(path); err != nil {
		return nil, Nothing
	}
	uid, ok := userID()
	if !ok {
		return nil, Off
	}
	var rec Saved
	if !readPrivate(path, &rec, 64<<10) || rec.Version != savedVersion || rec.Block != block || len(rec.Command) == 0 || slices.ContainsFunc(rec.Command, func(a string) bool { return !validText(a) }) {
		var head struct {
			Program string `json:"program"`
		}
		if !readPrivateWith(path, &head, 64<<10, false) {
			forget(path)
			return nil, Nothing
		}
		return &Saved{Program: head.Program}, Unknown
	}
	if rec.User != uid {
		forget(path)
		return nil, Nothing
	}
	var mark struct {
		ID string `json:"id"`
	}
	if readPrivate(path+".tried", &mark, 4096) && mark.ID == rec.ID {
		return &rec, Tried
	}
	b, _ := json.Marshal(map[string]string{"id": rec.ID})
	if !writePrivate(path+".tried", b) {
		return &rec, Tried
	}
	return &rec, Ready
}

// Discard removes a block's saved record and its mark.
func (s *Store) Discard(block string) {
	s.save(block, nil)
}

// validText reports whether s may reach a program as an argument.
func validText(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f })
}
