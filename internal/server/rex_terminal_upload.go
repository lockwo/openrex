package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lockwo/openrex/internal/privatefs"
	rterminal "github.com/lockwo/openrex/internal/rextypes/terminal"
)

// A terminal block's upload_begin receives a file a user dropped on the
// terminal, on a rex.data.bytes.v1 stream. Each file is kept in its own
// directory below the server's uploads directory, and once every file of
// its batch has arrived the terminal types their paths as a paste.

type pendingUpload struct {
	client       string
	t            *terminal
	name         string
	size         int64
	batch        string
	index, count int
	timer        *time.Timer
}

type uploadBatch struct {
	paths []string
	got   int
	timer *time.Timer
}

func (s *Server) terminalUploadBegin(caller string, ref rexBlockRef, raw json.RawMessage) (any, error) {
	t, _, _, err := s.rexBlock(ref, false)
	if err != nil {
		return nil, err
	}
	var in rterminal.UploadBeginReq
	if err := rexBlockArgs(terminalCreator, "upload_begin", raw, &in); err != nil {
		return nil, err
	}
	p := struct {
		Ref, Name, Batch string
		Size             int64
		Index, Count     int
	}{string(in.Ref), in.Name, in.Batch, in.Size, in.Index, in.Count}
	name, err := uploadName(p.Name)
	if err != nil {
		return nil, err
	}
	if err := checkRef(p.Ref, "upload:"); err != nil {
		return nil, err
	}
	if p.Size < 0 {
		return nil, &fault{400, fmt.Sprintf("size %d is negative", p.Size)}
	}
	if p.Batch != "" && (p.Index < 0 || p.Index >= p.Count) {
		return nil, &fault{400, fmt.Sprintf("index %d is not within a batch of %d files", p.Index, p.Count)}
	}
	s.mu.RLock()
	issue := s.aux.tickets
	s.mu.RUnlock()
	if issue == nil {
		return nil, &fault{501, "data streams need the Rex control socket"}
	}
	s.mu.RLock()
	_, reserved := s.aux.uploads[downloadKey{ref.SessionID, ref.BlockID, p.Ref}]
	s.mu.RUnlock()
	if reserved {
		return nil, &fault{400, "upload " + p.Ref + " is already reserved"}
	}
	tk, ms, err := issue(caller, ref.SessionID, ref.BlockID, p.Ref, BytesProtocol)
	if err != nil {
		return nil, err
	}
	key := downloadKey{ref.SessionID, ref.BlockID, p.Ref}
	u := &pendingUpload{client: caller, t: t, name: name, size: p.Size, batch: p.Batch, index: p.Index, count: p.Count}
	s.mu.Lock()
	if s.aux.uploads == nil {
		s.aux.uploads = map[downloadKey]*pendingUpload{}
	}
	if old := s.aux.uploads[key]; old != nil {
		old.timer.Stop()
	}
	s.aux.uploads[key] = u
	u.timer = time.AfterFunc(transferTTL, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.aux.uploads[key] == u {
			delete(s.aux.uploads, key)
		}
	})
	s.mu.Unlock()
	return struct {
		Ticket      string `json:"ticket"`
		ExpiresInMS int    `json:"expires_in_ms"`
	}{tk, ms}, nil
}

// uploadName is the name a dropped file is kept under, as Rex cleans it:
// the part after the last slash or backslash, without invalid UTF-8,
// control characters or format characters other than ZWNJ and ZWJ, and
// "upload" when nothing is left. A longer name is cut to 247 bytes on a
// character boundary, keeping an extension of up to 32 bytes.
func uploadName(name string) (string, error) {
	name = strings.ToValidUTF8(name, "")
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	name = strings.Map(func(r rune) rune {
		if r != '\u200c' && r != '\u200d' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
			return -1
		}
		return r
	}, name)
	switch name {
	case "":
		return "upload", nil
	case ".", "..":
		return "", &fault{400, fmt.Sprintf("upload name %q is not a file name", name)}
	}
	const longest = 247
	if len(name) <= longest {
		return name, nil
	}
	ext := 0
	if i := strings.LastIndexByte(name, '.'); i >= 0 && len(name)-i <= 32 {
		ext = len(name) - i
	}
	cut := longest - ext
	for cut > 0 && !utf8.RuneStart(name[cut]) {
		cut--
	}
	return name[:cut] + name[len(name)-ext:], nil
}

// serveTerminalUpload receives a file upload_begin reserved.
func (s *Server) serveTerminalUpload(ctx context.Context, client, sessionID, blockID, ref string, conn ByteConn) error {
	key := downloadKey{sessionID, blockID, ref}
	s.mu.Lock()
	u := s.aux.uploads[key]
	if u != nil && u.client == client {
		delete(s.aux.uploads, key)
		u.timer.Stop()
	}
	s.mu.Unlock()
	root := processDir(uploadsKind)
	if u == nil || u.client != client {
		return errStreamRef
	}
	if err := conn.CloseWrite(); err != nil {
		return err
	}
	if root == "" {
		// Without a state directory, uploads go to the shared temporary
		// directory, where another account could make this name first, or
		// make it a link: a directory that is not this account's own and
		// private is refused.
		root = filepath.Join(os.TempDir(), fmt.Sprintf("openrex-uploads-%d", os.Getuid()))
		if err := privatefs.EnsureDir(root); err != nil {
			log.Printf("terminal block: upload refused: %v", err)
			return errStreamRule
		}
	}
	dir := filepath.Join(root, strings.TrimPrefix(blockID, "block:"), strings.TrimPrefix(ref, "upload:"))
	path := filepath.Join(dir, u.name)
	fail := func(err error) error {
		_ = os.Remove(path)
		_ = os.Remove(dir)
		if ctx.Err() != nil {
			return errStreamCanceled
		}
		log.Printf("terminal block: upload refused: %v", err)
		return errStreamRule
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fail(err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fail(err)
	}
	n, err := io.Copy(f, io.LimitReader(conn, u.size+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n != u.size {
		err = fmt.Errorf("received %d bytes of a %d byte file", n, u.size)
	}
	if err != nil {
		return fail(err)
	}
	if _, err := io.Copy(io.Discard, conn); err != nil {
		return fail(err)
	}
	s.uploaded(sessionID, blockID, u, path)
	return nil
}

// uploaded types the paths of a batch once all of its files are in.
func (s *Server) uploaded(sessionID, blockID string, u *pendingUpload, path string) {
	paths := []string{path}
	if u.batch != "" {
		key := sessionID + "\x00" + blockID + "\x00" + u.batch
		s.mu.Lock()
		if s.aux.batches == nil {
			s.aux.batches = map[string]*uploadBatch{}
		}
		b := s.aux.batches[key]
		if b == nil || len(b.paths) != u.count {
			if b != nil {
				b.timer.Stop()
			}
			b = &uploadBatch{paths: make([]string, u.count)}
			s.aux.batches[key] = b
			b.timer = time.AfterFunc(transferTTL, func() {
				s.mu.Lock()
				defer s.mu.Unlock()
				if s.aux.batches[key] == b {
					delete(s.aux.batches, key)
				}
			})
		}
		if b.paths[u.index] == "" {
			b.got++
		}
		b.paths[u.index] = path
		done := b.got == len(b.paths)
		if done {
			b.timer.Stop()
			delete(s.aux.batches, key)
		}
		s.mu.Unlock()
		if !done {
			return
		}
		paths = b.paths
	}
	var text strings.Builder
	for _, p := range paths {
		text.WriteString(shellQuote(p))
		text.WriteByte(' ')
	}
	// Rex hands the paths to the terminal as a paste event, which Ghostty
	// encodes for the terminal's bracketed paste mode.
	t := u.t
	t.clearSelection()
	if err := t.rexPaste(text.String()); err != nil {
		log.Printf("terminal block: typing uploaded paths: %v", err)
	}
}

// shellQuote puts a backslash before each byte a shell would treat
// specially, as Rex does for an uploaded path.
func shellQuote(p string) string {
	var b strings.Builder
	for i := range len(p) {
		if strings.IndexByte("\\\"'$`*? |()&;<>#!~[]{}", p[i]) >= 0 {
			b.WriteByte('\\')
		}
		b.WriteByte(p[i])
	}
	return b.String()
}
