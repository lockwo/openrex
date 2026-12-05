package server

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/lockwo/openrex/internal/rextypes/filesystem"
	"github.com/lockwo/openrex/internal/transfer"
)

// The fs block copies files and directories to and from the client as one
// tar on a rex.data.bytes.v1 stream, as rex cp uses it.

const transferTTL = 60 * time.Second

var canonicalUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type fsBlock struct {
	dir     string
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	pending map[string]*fsTransfer
}

type fsTransfer struct {
	client string
	timer  *time.Timer
	// A download's matches, or an upload's destination.
	roots          []string
	entries, size  int64
	dest           string
	into           bool
	declaredRoots  int64
	declaredFiles  int64
	declaredLength int64
}

func homeDir() string {
	if h, err := os.UserHomeDir(); err == nil {
		return h
	}
	return "/"
}

func newFSBlock(raw json.RawMessage) (*fsBlock, error) {
	var o struct {
		WorkingDir string `json:"working_dir"`
	}
	if len(raw) != 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &o); err != nil {
			return nil, &fault{400, "decoding flavor options: " + err.Error()}
		}
	}
	dir := homeDir()
	if o.WorkingDir != "" {
		if !filepath.IsAbs(o.WorkingDir) && !strings.HasPrefix(o.WorkingDir, "~") {
			return nil, &fault{400, fmt.Sprintf("working_dir: %q is not an absolute path and does not start with ~", o.WorkingDir)}
		}
		dir = expandHome(o.WorkingDir, "/")
		fi, err := os.Stat(dir)
		if err != nil {
			return nil, &fault{400, "working_dir: " + err.Error()}
		}
		if !fi.IsDir() {
			return nil, &fault{400, "working_dir: " + dir + " is not a directory"}
		}
	}
	// As on Rex, the block keeps a journal of the stages its copies fill.
	if journal := processDir(stagingKind); journal != "" {
		_ = os.MkdirAll(journal, 0o700)
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &fsBlock{dir: dir, ctx: ctx, cancel: cancel, pending: map[string]*fsTransfer{}}, nil
}

// expandHome resolves ~ and ~/x against the home directory, and a relative
// path against base.
func expandHome(p, base string) string {
	switch {
	case p == "~":
		return homeDir()
	case strings.HasPrefix(p, "~/"):
		return filepath.Join(homeDir(), p[2:])
	case filepath.IsAbs(p):
		return filepath.Clean(p)
	}
	return filepath.Join(base, p)
}

func (b *fsBlock) close() {
	b.cancel()
	b.mu.Lock()
	defer b.mu.Unlock()
	for ref, t := range b.pending {
		if t.timer != nil {
			t.timer.Stop()
		}
		delete(b.pending, ref)
	}
}

// decodeMethodArgs decodes a block method's arguments, reporting missing
// required ones as Rex's schema validation does. Unknown keys are ignored.
func checkRef(ref, prefix string) error {
	id, ok := strings.CutPrefix(ref, prefix)
	if !ok {
		return &fault{400, fmt.Sprintf("ref %q does not start with %q", ref, prefix)}
	}
	if !canonicalUUID.MatchString(id) {
		return &fault{400, fmt.Sprintf("ref %q does not end with a UUID in canonical form", ref)}
	}
	return nil
}

func notFound(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return &fault{404, "not found: " + err.Error()}
	}
	return &fault{400, err.Error()}
}

func (b *fsBlock) register(ref string, t *fsTransfer, ticket func(string) (string, int, error)) (string, int, error) {
	b.mu.Lock()
	if b.pending[ref] != nil {
		b.mu.Unlock()
		return "", 0, &fault{400, fmt.Sprintf("ref %q is already in use", ref)}
	}
	b.pending[ref] = t
	b.mu.Unlock()
	tk, ms, err := ticket(ref)
	b.mu.Lock()
	defer b.mu.Unlock()
	if err != nil {
		delete(b.pending, ref)
		return "", 0, err
	}
	t.timer = time.AfterFunc(transferTTL, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.pending[ref] == t {
			delete(b.pending, ref)
		}
	})
	return tk, ms, nil
}

func (b *fsBlock) downloadBegin(client string, raw json.RawMessage, ticket func(string) (string, int, error)) (any, error) {
	var in filesystem.DownloadBeginReq
	if err := rexBlockArgs(fsCreator, "download_begin", raw, &in); err != nil {
		return nil, err
	}
	p := struct {
		Ref       string
		Paths     []string
		Recursive bool
	}{string(in.Ref), in.Paths, in.Recursive}
	if err := checkRef(p.Ref, "download:"); err != nil {
		return nil, err
	}
	if len(p.Paths) == 0 {
		return nil, &fault{400, "paths is empty"}
	}
	t := &fsTransfer{client: client}
	names := map[string]string{}
	for _, want := range p.Paths {
		pattern := expandHome(want, b.dir)
		matches := []string{pattern}
		if strings.ContainsAny(want, `*?[\`) {
			var err error
			if matches, err = filepath.Glob(pattern); err != nil {
				return nil, &fault{400, fmt.Sprintf("%s: %v", pattern, err)}
			}
			if len(matches) == 0 {
				return nil, &fault{404, "not found: " + pattern + " matches nothing"}
			}
		}
		for _, m := range matches {
			fi, err := os.Stat(m)
			if err != nil {
				return nil, notFound(err)
			}
			switch {
			case fi.IsDir() && !p.Recursive:
				return nil, &fault{400, m + ": is a directory; copying one needs recursion"}
			case !fi.IsDir() && !fi.Mode().IsRegular():
				return nil, &fault{400, m + ": is not a file or a directory, so it cannot be copied"}
			case !fi.IsDir():
				f, err := os.Open(m)
				if err != nil {
					return nil, &fault{400, err.Error()}
				}
				f.Close()
			}
			name := filepath.Base(m)
			if other, dup := names[name]; dup {
				return nil, &fault{400, fmt.Sprintf("%s: has the same name as %s, so one would replace the other", m, other)}
			}
			names[name] = m
			entries, size, err := transfer.Count(m, fi)
			if err != nil {
				return nil, notFound(err)
			}
			t.entries += entries
			t.size += size
			t.roots = append(t.roots, m)
		}
	}
	tk, ms, err := b.register(p.Ref, t, ticket)
	if err != nil {
		return nil, err
	}
	return struct {
		Ticket      string `json:"ticket"`
		ExpiresInMS int    `json:"expires_in_ms"`
		Roots       int    `json:"roots"`
		Entries     int64  `json:"entries"`
		Size        int64  `json:"size"`
	}{tk, ms, len(t.roots), int64(t.entries), int64(t.size)}, nil
}

func (b *fsBlock) uploadBegin(client string, raw json.RawMessage, ticket func(string) (string, int, error)) (any, error) {
	var in filesystem.UploadBeginReq
	if err := rexBlockArgs(fsCreator, "upload_begin", raw, &in); err != nil {
		return nil, err
	}
	p := struct {
		Ref                  string
		Path                 string
		Roots, Entries, Size int64
	}{string(in.Ref), in.Path, int64(in.Roots), int64(in.Entries), in.Size}
	if err := checkRef(p.Ref, "upload:"); err != nil {
		return nil, err
	}
	if p.Roots < 1 || p.Entries < p.Roots || p.Size < 0 {
		return nil, &fault{400, fmt.Sprintf("roots %d, entries %d and size %d do not describe a tar with something in it", p.Roots, p.Entries, p.Size)}
	}
	trailing := strings.HasSuffix(p.Path, "/") || strings.HasSuffix(p.Path, string(filepath.Separator))
	dest := b.dir
	if p.Path != "" {
		dest = expandHome(p.Path, b.dir)
	}
	t := &fsTransfer{client: client, dest: dest, declaredRoots: p.Roots, declaredFiles: p.Entries, declaredLength: p.Size}
	fi, err := os.Stat(dest)
	switch {
	case err == nil && fi.IsDir():
		t.into = true
	case trailing && (err == nil || errors.Is(err, fs.ErrNotExist)):
		return nil, &fault{400, dest + ": is not a directory"}
	case err == nil:
		if p.Roots != 1 {
			return nil, &fault{400, fmt.Sprintf("%s: is not a directory, and %d sources cannot share one name", dest, p.Roots)}
		}
	case errors.Is(err, fs.ErrNotExist):
		parent, err := os.Stat(filepath.Dir(dest))
		if err != nil {
			return nil, notFound(err)
		}
		if !parent.IsDir() {
			return nil, &fault{400, filepath.Dir(dest) + ": is not a directory"}
		}
		if p.Roots != 1 {
			return nil, &fault{400, fmt.Sprintf("%s: is not a directory, and %d sources cannot share one name", dest, p.Roots)}
		}
	default:
		return nil, &fault{400, err.Error()}
	}
	room := dest
	if !t.into {
		room = filepath.Dir(dest)
	}
	if free, ok := freeBytes(room); ok && uint64(p.Size) > free {
		return nil, &fault{507, fmt.Sprintf("%s has room for %d bytes, and the upload holds %d", room, free, p.Size)}
	}
	tk, ms, err := b.register(p.Ref, t, ticket)
	if err != nil {
		return nil, err
	}
	return struct {
		Ticket      string `json:"ticket"`
		ExpiresInMS int    `json:"expires_in_ms"`
		Path        string `json:"path"`
	}{tk, ms, dest}, nil
}

func (b *fsBlock) serve(ctx context.Context, client, ref string, conn ByteConn) error {
	b.mu.Lock()
	t := b.pending[ref]
	if t != nil && t.client == client {
		delete(b.pending, ref)
		if t.timer != nil {
			t.timer.Stop()
		}
	}
	b.mu.Unlock()
	if t == nil || t.client != client {
		return errStreamRef
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(b.ctx, cancel)
	defer stop()
	var err error
	if strings.HasPrefix(ref, "download:") {
		err = t.send(ctx, conn)
	} else {
		err = t.receive(ctx, conn)
	}
	if err != nil && ctx.Err() != nil {
		return errStreamCanceled
	}
	return err
}

// chunks turns each write into binary messages of at most 32 KiB.
type chunks struct{ w io.Writer }

func (c chunks) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		k := min(len(p), 32<<10)
		m, err := c.w.Write(p[:k])
		n += m
		if err != nil {
			return n, err
		}
		p = p[k:]
	}
	return n, nil
}

func (t *fsTransfer) send(ctx context.Context, conn ByteConn) error {
	// The client sends nothing but its end marker.
	go func() { _, _ = io.Copy(io.Discard, conn) }()
	buf := bufio.NewWriterSize(chunks{conn}, 32<<10)
	if err := transfer.Send(ctx, buf, t.roots, nil); err != nil {
		if ctx.Err() != nil {
			return err
		}
		log.Printf("fs block: download failed: %v", err)
		return &StreamClose{1011, "data provider failed"}
	}
	if err := buf.Flush(); err != nil {
		return err
	}
	return conn.CloseWrite()
}

func (t *fsTransfer) receive(ctx context.Context, conn ByteConn) error {
	if err := conn.CloseWrite(); err != nil {
		return err
	}
	st, err := transfer.Receive(ctx, conn, transfer.Plan{Dest: t.dest, Into: t.into, Roots: t.declaredRoots, Entries: t.declaredFiles, Size: t.declaredLength, Journal: journalStage})
	if err == nil {
		err = st.Commit()
	}
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		// The client learns that the copy changed nothing; the log says why.
		log.Printf("fs block: upload refused: %v", err)
		return errStreamRule
	}
	return nil
}
