package cli

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"github.com/coder/websocket"
	"github.com/lockwo/openrex/internal/transport"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/lockwo/openrex/internal/hosts"
	"github.com/lockwo/openrex/internal/transfer"
)

// cp copies files between this machine and a server through an fs block:
// one tar on a rex.data.bytes.v1 stream, staged at the destination and moved
// into place once all of it has arrived.

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

type cpOperand struct {
	text   string
	remote bool
	path   string // after the colon for a server path
	host   string // the host label before the colon, if any
}

// parseCpOperand reads :path and label:path as server paths when label is
// a known host. Anything else is a path on this machine.
func parseCpOperand(s string, known func(string) bool) cpOperand {
	if rest, ok := strings.CutPrefix(s, ":"); ok {
		return cpOperand{text: s, remote: true, path: rest}
	}
	if label, rest, ok := strings.Cut(s, ":"); ok && label != "" && !strings.ContainsAny(label, `/\`) && known(label) {
		return cpOperand{text: s, remote: true, path: rest, host: label}
	}
	return cpOperand{text: s, path: s}
}

func runCp(ctx context.Context, c *client, in *invocation) (int, error) {
	if len(in.args) < 2 {
		return 0, usage(in.cmd, "give at least one source and a destination")
	}
	// A label names a host of the host directory: this machine's hosts and
	// the home's.
	found := map[string]*hosts.Record{}
	known := func(label string) bool {
		if _, ok := found[label]; !ok {
			found[label] = knownHost(label)
		}
		return found[label] != nil
	}
	ops := make([]cpOperand, len(in.args))
	for i, a := range in.args {
		ops[i] = parseCpOperand(a, known)
	}
	sources, dest := ops[:len(ops)-1], ops[len(ops)-1]
	allRemote, anyRemote := true, false
	for _, s := range sources {
		allRemote = allRemote && s.remote
		anyRemote = anyRemote || s.remote
	}
	switch {
	case dest.remote && anyRemote:
		return 0, usage(in.cmd, "the sources and the destination are all on a server; openrex cp copies between this machine and one server")
	case !dest.remote && !allRemote:
		return 0, usage(in.cmd, "nothing here is on a server; write a server's path as :path, or as label:path for a known host")
	}
	host := dest.host
	if !dest.remote {
		for _, s := range sources {
			if s.path == "" {
				return 0, usage(in.cmd, "a source on the server needs a path after the colon")
			}
			if host == "" {
				host = s.host
			}
		}
	}
	if host != "" {
		srv, err := reachHost(found[host])
		if err != nil {
			return 0, err
		}
		c.close()
		c = &client{srv: srv, info: cliInfo()}
		defer c.close()
	}
	t := &cpTransfer{c: c, in: in}
	if dest.remote {
		return t.upload(ctx, sources, dest.path)
	}
	paths := make([]string, len(sources))
	for i, s := range sources {
		paths[i] = s.path
	}
	return t.download(ctx, paths, dest.path)
}

type cpTransfer struct {
	c     *client
	in    *invocation
	conn  *transport.Control
	sid   string
	block string
}

// begin opens the control connection and creates the copy's fs block in
// the chosen session.
func (t *cpTransfer) begin(ctx context.Context) error {
	query := t.in.str("session")
	results, err := t.c.resolveAll(ctx, []string{"session"}, []string{query}, "", "")
	if err != nil {
		return err
	}
	r := results[0]
	// As with Rex's CLI, a copy given no session when several are
	// available keeps its block in the first of them.
	if r.Status == "ambiguous" && query == "" {
		for i := range r.Candidates {
			if r.Candidates[i].Session != "" {
				r.Status, r.Target = "resolved", &r.Candidates[i]
				break
			}
		}
	}
	if r.Status != "resolved" || r.Target == nil {
		if strings.TrimSpace(query) == "" && r.Status == "not_found" {
			return fail(3, "the server has no session to hold the copy's block; create one with openrex new")
		}
		return targetError([]string{"session"}, query, r)
	}
	t.sid = r.Target.Session
	if t.conn, err = t.c.control(ctx); err != nil {
		return err
	}
	if err := t.call(ctx, "session.attach", map[string]string{"session_id": t.sid}, nil); err != nil {
		return err
	}
	var created struct {
		Block string `json:"block_id"`
	}
	if err := t.call(ctx, "session.new_block", map[string]any{"session_id": t.sid, "flavor": "com.superlogical.fs.fs", "options": map[string]string{"working_dir": "~"}, "label": "rex cp"}, &created); err != nil {
		return err
	}
	t.block = created.Block
	return nil
}

func (t *cpTransfer) call(ctx context.Context, method string, payload, result any) error {
	err := t.conn.Call(ctx, method, payload, result)
	var we *transport.WireError
	if errors.As(err, &we) {
		code := 1
		if we.Code == "session_not_found" {
			code = 3
		}
		return fail(code, "%s", we.Message)
	}
	return err
}

func (t *cpTransfer) end() {
	if t.conn == nil {
		return
	}
	if t.block != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = t.conn.Call(ctx, "block.close", map[string]string{"session_id": t.sid, "block_id": t.block}, nil)
		cancel()
	}
	t.conn.Close()
}

func (t *cpTransfer) method(ctx context.Context, name string, args, result any) error {
	return t.call(ctx, "block.method", map[string]any{"session_id": t.sid, "block_id": t.block, "method": name, "args": args}, result)
}

// streamError explains how a copy's stream ended badly. Nothing changed.
func streamError(err error) error {
	var end *transport.StreamEnd
	if !errors.As(err, &end) {
		return err
	}
	switch end.Code {
	case 4006:
		return fail(1, "the server refused the upload: a file would have replaced a directory or a directory a file, or the server could not create one of the entries (the server's log says which); nothing was changed")
	case 4000:
		return fail(1, "the copy's block was closed on the server before it finished; nothing was changed")
	}
	return fail(1, "the copy was cut off before it finished; nothing was changed")
}

func (t *cpTransfer) upload(ctx context.Context, sources []cpOperand, dest string) (int, error) {
	var roots []string
	var entries, size int64
	names := map[string]string{}
	for _, s := range sources {
		abs, err := filepath.Abs(s.path)
		if err != nil {
			return 0, fail(1, "%v", err)
		}
		fi, err := os.Stat(abs)
		if err != nil {
			return 0, fail(1, "%v", err)
		}
		switch {
		case fi.IsDir() && !t.in.on("recursive") && s.path == "":
			// Rex names an empty operand with nothing before the reason.
			return 0, usage(t.in.cmd, "is a directory; copying one needs recursion")
		case fi.IsDir() && !t.in.on("recursive"):
			return 0, usage(t.in.cmd, "%s: is a directory; copying one needs recursion", s.path)
		case !fi.IsDir() && !fi.Mode().IsRegular():
			return 0, fail(1, "%s: is not a file or a directory, so it cannot be copied", abs)
		}
		if other, dup := names[filepath.Base(abs)]; dup {
			return 0, fail(1, "%s: has the same name as %s, so one would replace the other", abs, other)
		}
		names[filepath.Base(abs)] = abs
		e, n, err := transfer.Count(abs, fi)
		if err != nil {
			return 0, fail(1, "%v", err)
		}
		roots, entries, size = append(roots, abs), entries+e, size+n
	}
	defer t.end()
	if err := t.begin(ctx); err != nil {
		return 0, err
	}
	args := map[string]any{"ref": "upload:" + newUUID(), "roots": len(roots), "entries": entries, "size": size}
	if dest != "" {
		args["path"] = dest
	}
	var begun struct {
		Ticket string `json:"ticket"`
	}
	if err := t.method(ctx, "upload_begin", args, &begun); err != nil {
		return 0, err
	}
	stream, err := t.conn.OpenBytes(ctx, begun.Ticket)
	if err != nil {
		return 0, err
	}
	defer stream.Abort()
	progress := t.progress(entries, size)
	// The server's reason for ending the stream arrives on its read side. A
	// write that fails because the server already closed waits for it.
	ended := make(chan error, 1)
	go func() { _, err := io.Copy(io.Discard, stream); ended <- err }()
	buf := bufio.NewWriterSize(stream, 64<<10)
	err = transfer.Send(ctx, buf, roots, progress.update)
	if err == nil {
		err = buf.Flush()
	}
	if err == nil {
		err = stream.CloseWrite()
	}
	if err == nil {
		// One reader at a time: the drain sees the server's close, or stops
		// at its end-of-data message, after which Finish reads the close.
		select {
		case err = <-ended:
			if err == nil || errors.Is(err, io.EOF) {
				err = stream.Finish()
			} else {
				err = closeEnd(err)
			}
		case <-ctx.Done():
			err = ctx.Err()
		}
	} else if _, local := err.(*fs.PathError); !local && ctx.Err() == nil {
		// A write that the server's close cut short: the drain has its reason.
		select {
		case reason := <-ended:
			if e := closeEnd(reason); e != nil {
				err = e
			}
		case <-time.After(2 * time.Second):
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if _, local := err.(*fs.PathError); local {
			return 0, fail(1, "%v", err)
		}
		return 0, streamError(err)
	}
	progress.done()
	return 0, nil
}

// closeEnd is how a stream that its reader saw close ended: nil for a normal
// close, else a *transport.StreamEnd.
func closeEnd(err error) error {
	var ce websocket.CloseError
	if errors.As(err, &ce) {
		if ce.Code == websocket.StatusNormalClosure {
			return nil
		}
		return &transport.StreamEnd{Code: int(ce.Code), Reason: ce.Reason}
	}
	return &transport.StreamEnd{Code: -1, Reason: err.Error()}
}

func (t *cpTransfer) download(ctx context.Context, paths []string, dest string) (int, error) {
	abs, err := filepath.Abs(dest)
	if err != nil {
		return 0, fail(1, "%v", err)
	}
	trailing := strings.HasSuffix(dest, "/") || strings.HasSuffix(dest, string(filepath.Separator))
	into := false
	fi, err := os.Stat(abs)
	switch {
	case err == nil && fi.IsDir():
		into = true
	case trailing && (err == nil || errors.Is(err, fs.ErrNotExist)):
		return 0, usage(t.in.cmd, "%s: is not a directory", abs)
	case err == nil || errors.Is(err, fs.ErrNotExist):
		if len(paths) > 1 {
			return 0, usage(t.in.cmd, "%s: is not a directory, and %d sources cannot share one name", abs, len(paths))
		}
		if err != nil {
			if _, err := os.Stat(filepath.Dir(abs)); err != nil {
				return 0, fail(1, "%v", err)
			}
		}
	default:
		return 0, fail(1, "%v", err)
	}
	defer t.end()
	if err := t.begin(ctx); err != nil {
		return 0, err
	}
	args := map[string]any{"ref": "download:" + newUUID(), "paths": paths}
	if t.in.on("recursive") {
		args["recursive"] = true
	}
	var begun struct {
		Ticket  string `json:"ticket"`
		Roots   int64  `json:"roots"`
		Entries int64  `json:"entries"`
		Size    int64  `json:"size"`
	}
	if err := t.method(ctx, "download_begin", args, &begun); err != nil {
		return 0, err
	}
	if !into && begun.Roots > 1 {
		return 0, fail(1, "%s: is not a directory, and %d sources cannot share one name", abs, begun.Roots)
	}
	stream, err := t.conn.OpenBytes(ctx, begun.Ticket)
	if err != nil {
		return 0, err
	}
	defer stream.Abort()
	if err := stream.CloseWrite(); err != nil {
		return 0, streamError(err)
	}
	progress := t.progress(begun.Entries, begun.Size)
	plan := transfer.Plan{Dest: abs, Into: into, Roots: begun.Roots, Entries: begun.Entries, Size: begun.Size, Progress: progress.update}
	if into {
		// Each name lands in the directory as it is: only the ones asked
		// for may, so a server cannot plant others there.
		plan.Root = requested(paths)
	}
	staged, err := transfer.Receive(ctx, stream, plan)
	if err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		var rule *transfer.RuleError
		if errors.As(err, &rule) {
			return 0, fail(1, "the server sent what was not asked for (%v); nothing was changed", err)
		}
		if end := stream.Finish(); end != nil {
			return 0, streamError(end)
		}
		return 0, fail(1, "%v", err)
	}
	if err := stream.Finish(); err != nil {
		staged.Discard()
		return 0, streamError(err)
	}
	if err := staged.Commit(); err != nil {
		return 0, fail(1, "%v", err)
	}
	progress.done()
	return 0, nil
}

// requested approves the top-level names a download of paths may hold: the
// last element of each path, or a match of a glob's last element. A path
// whose last element names no entry of its own, such as . or ~, allows one
// name the server chooses.
func requested(paths []string) func(string) bool {
	var literal, globs []string
	free := 0
	for _, p := range paths {
		glob := strings.ContainsAny(p, `*?[\`)
		// A Windows server separates with backslashes as well, so either
		// reading of the last element counts.
		chosen := false
		for _, base := range []string{lastElement(p, "/"), lastElement(p, `/\`)} {
			switch {
			case base == "" || base == "." || base == ".." || base == "~":
				chosen = true
			case glob:
				globs = append(globs, base)
			default:
				literal = append(literal, base)
			}
		}
		if chosen {
			free++
		}
	}
	return func(name string) bool {
		for _, l := range literal {
			// A server on a case-insensitive file system may name the
			// entry as it is on disk.
			if strings.EqualFold(name, l) {
				return true
			}
		}
		for _, g := range globs {
			if ok, _ := path.Match(g, name); ok {
				return true
			}
		}
		if free > 0 {
			free--
			return true
		}
		return false
	}
}

// lastElement is p's last element, with any of seps separating elements.
func lastElement(p, seps string) string {
	p = strings.TrimRight(p, seps)
	return p[strings.LastIndexAny(p, seps)+1:]
}

// cpProgress reports how far a copy has got on standard error: at once,
// then at most once a second, then when it is done.
type cpProgress struct {
	mu             sync.Mutex
	out            io.Writer
	entries, size  int64
	bytes, done_   int64
	last           time.Time
	printed, quiet bool
}

func (t *cpTransfer) progress(entries, size int64) *cpProgress {
	return &cpProgress{out: t.in.stderr, entries: entries, size: size, quiet: !t.in.on("progress")}
}

func (p *cpProgress) update(bytes, entries int64) {
	if p.quiet {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.bytes += bytes
	p.done_ += entries
	if !p.printed || time.Since(p.last) >= time.Second {
		p.print()
	}
}

func (p *cpProgress) done() {
	if p.quiet {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.print()
}

func (p *cpProgress) print() {
	p.printed, p.last = true, time.Now()
	fmt.Fprintf(p.out, "%s / %s, %d / %d entries\n", formatByteCount(p.bytes), formatByteCount(p.size), p.done_, p.entries)
}

func formatByteCount(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	v, unit := float64(n)/1024, 0
	for v >= 1024 && unit < 5 {
		v /= 1024
		unit++
	}
	return fmt.Sprintf("%.1f %ciB", v, "KMGTPE"[unit])
}
