package server

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/lockwo/openrex/internal/procinfo"
	rterminal "github.com/lockwo/openrex/internal/rextypes/terminal"
)

// A terminal block's download_begin serves one file from the terminal's
// machine on a rex.data.bytes.v1 stream. Rex apps use it to open a file
// link from a terminal on another computer: they download the file and
// open the copy.

type downloadKey struct{ session, block, ref string }

type pendingDownload struct {
	client string
	file   *os.File
	timer  *time.Timer
}

type downloadReply struct {
	Ticket      string    `json:"ticket,omitempty"`
	ExpiresInMS *int      `json:"expires_in_ms,omitempty"`
	NotModified bool      `json:"not_modified,omitempty"`
	Path        string    `json:"path"`
	Name        string    `json:"name"`
	Size        int64     `json:"size"`
	ModifiedAt  time.Time `json:"modified_at"`
	Version     string    `json:"version,omitempty"`
}

// processDir is the working directory of the terminal's foreground
// command, or failing that of the program it started, as the system
// reports it: "" when neither can be read.
func (t *terminal) processDir() string {
	if pid := foregroundCommand(t.dev); pid > 0 {
		if dir := procinfo.Cwd(pid); dir != "" {
			return dir
		}
	}
	if t.cmd.Process != nil {
		return procinfo.Cwd(t.cmd.Process.Pid)
	}
	return ""
}

// workingDir is the working directory of the terminal's foreground
// process, or the best this machine can tell.
func (t *terminal) workingDir() string {
	if dir := t.processDir(); dir != "" {
		return dir
	}
	t.mu.Lock()
	pwd := t.titles.pwd
	t.mu.Unlock()
	if filepath.IsAbs(pwd) {
		return pwd
	}
	if t.cmd.Dir != "" {
		return t.cmd.Dir
	}
	return homeDir()
}

// downloadPath resolves a download_begin path as Rex does: ~ is the home
// directory, a relative path is relative to dir, and percent escapes stay.
func downloadPath(p, dir string) string {
	switch {
	case p == "~":
		return homeDir()
	case strings.HasPrefix(p, "~/"):
		return filepath.Join(homeDir(), p[2:])
	}
	if runtime.GOOS == "windows" {
		if len(p) >= 3 && p[0] == '/' && p[2] == ':' {
			return filepath.FromSlash(p[1:])
		}
		if strings.HasPrefix(p, `\`) || strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//") {
			return filepath.Join(filepath.VolumeName(dir), p)
		}
	}
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(dir, p)
}

// relativePath reports whether downloadPath resolves p against the
// working directory.
func relativePath(p string) bool {
	if p == "~" || strings.HasPrefix(p, "~/") || filepath.IsAbs(p) {
		return false
	}
	return runtime.GOOS != "windows" || !strings.HasPrefix(p, `\`) && !strings.HasPrefix(p, "/")
}

// fileVersion changes whenever the file's contents may have. A file changed
// within the last second may change again within the same timestamp, so it
// has none.
func fileVersion(fi os.FileInfo) string {
	if time.Since(fi.ModTime()) < time.Second {
		return ""
	}
	sum := sha256.Sum256(fmt.Appendf(nil, "%s\x00%d\x00%d", fileIdentity(fi), fi.Size(), fi.ModTime().UnixNano()))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

func (s *Server) terminalDownloadBegin(caller string, ref rexBlockRef, raw json.RawMessage) (any, error) {
	t, _, _, err := s.rexBlock(ref, false)
	if err != nil {
		return nil, err
	}
	var in rterminal.DownloadBeginReq
	if err := rexBlockArgs(terminalCreator, "download_begin", raw, &in); err != nil {
		return nil, err
	}
	p := struct{ Ref, Path, IfNoneMatch string }{string(in.Ref), in.Path, in.IfNoneMatch}
	if err := checkRef(p.Ref, "download:"); err != nil {
		return nil, err
	}
	if p.Path == "" {
		return nil, &fault{400, "path is empty"}
	}
	// Like Rex, a relative path is relative to the directory the system
	// reports for the terminal's process, never to one the shell reported
	// or the terminal started in.
	dir := ""
	if relativePath(p.Path) {
		if dir = t.processDir(); dir == "" {
			return nil, &fault{400, fmt.Sprintf("resolving %q: working directory is unknown, so give an absolute path", p.Path)}
		}
	}
	path := downloadPath(p.Path, dir)
	fi, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, &fault{404, "not found: " + path + " does not exist"}
	case err != nil:
		return nil, &fault{400, err.Error()}
	case fi.IsDir():
		return nil, &fault{400, "not a regular file: " + path + " is a directory"}
	case !fi.Mode().IsRegular():
		return nil, &fault{400, "not a regular file: " + path + " is a " + fi.Mode().Type().String()}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, &fault{400, fmt.Sprintf("opening %s: %v", path, err)}
	}
	// What was opened is what the stream sends.
	if fi, err = f.Stat(); err != nil {
		f.Close()
		return nil, &fault{400, fmt.Sprintf("opening %s: %v", path, err)}
	}
	r := downloadReply{Path: path, Name: filepath.Base(path), Size: fi.Size(), ModifiedAt: fi.ModTime(), Version: fileVersion(fi)}
	if p.IfNoneMatch != "" && p.IfNoneMatch == r.Version {
		f.Close()
		r.NotModified = true
		return r, nil
	}
	s.mu.RLock()
	issue := s.aux.tickets
	s.mu.RUnlock()
	if issue == nil {
		f.Close()
		return nil, &fault{501, "data streams need the Rex control socket"}
	}
	s.mu.RLock()
	_, reserved := s.aux.downloads[downloadKey{ref.SessionID, ref.BlockID, p.Ref}]
	s.mu.RUnlock()
	if reserved {
		f.Close()
		return nil, &fault{400, "download " + p.Ref + " is already reserved"}
	}
	tk, ms, err := issue(caller, ref.SessionID, ref.BlockID, p.Ref, BytesProtocol)
	if err != nil {
		f.Close()
		return nil, err
	}
	r.Ticket, r.ExpiresInMS = tk, &ms
	key := downloadKey{ref.SessionID, ref.BlockID, p.Ref}
	d := &pendingDownload{client: caller, file: f}
	s.mu.Lock()
	if s.aux.downloads == nil {
		s.aux.downloads = map[downloadKey]*pendingDownload{}
	}
	if old := s.aux.downloads[key]; old != nil {
		old.timer.Stop()
		old.file.Close()
	}
	s.aux.downloads[key] = d
	d.timer = time.AfterFunc(transferTTL, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.aux.downloads[key] == d {
			delete(s.aux.downloads, key)
			d.file.Close()
		}
	})
	s.mu.Unlock()
	return r, nil
}

// serveDownload sends a file download_begin opened. The client sends
// nothing but its end marker.
func (s *Server) serveDownload(ctx context.Context, client, sessionID, blockID, ref string, conn ByteConn) error {
	key := downloadKey{sessionID, blockID, ref}
	s.mu.Lock()
	d := s.aux.downloads[key]
	if d != nil && d.client == client {
		delete(s.aux.downloads, key)
		d.timer.Stop()
	}
	s.mu.Unlock()
	if d == nil || d.client != client {
		return errStreamRef
	}
	defer d.file.Close()
	go func() { _, _ = io.Copy(io.Discard, conn) }()
	stop := context.AfterFunc(ctx, func() { d.file.Close() })
	defer stop()
	buf := bufio.NewWriterSize(chunks{conn}, 32<<10)
	if _, err := io.Copy(buf, d.file); err != nil {
		if ctx.Err() != nil {
			return errStreamCanceled
		}
		log.Printf("terminal block: download failed: %v", err)
		return &StreamClose{1011, "data provider failed"}
	}
	if err := buf.Flush(); err != nil {
		return err
	}
	return conn.CloseWrite()
}
