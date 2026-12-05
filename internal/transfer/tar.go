// Package transfer copies file trees as one tar, as rex cp and the fs block
// exchange them: PAX headers with full-precision modification times, no
// owners, directories and symbolic links as they are, and nothing that is
// not a file, a directory or a link. A received tree is staged next to its
// destination and moves into place only once all of it has arrived.
package transfer

import (
	"archive/tar"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// Progress hears about bytes of file content and finished entries.
type Progress func(bytes, entries int64)

// Count reports how many entries and bytes of content a root holds: the
// root itself, and for a directory everything below it except devices,
// FIFOs and sockets. The root is followed if it is a symbolic link; links
// below it are not.
func Count(root string, fi fs.FileInfo) (entries, size int64, err error) {
	if !fi.IsDir() {
		return 1, fi.Size(), nil
	}
	err = filepath.WalkDir(walkable(root), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		switch {
		case d.IsDir(), d.Type()&fs.ModeSymlink != 0:
			entries++
		case d.Type().IsRegular():
			info, err := d.Info()
			if err != nil {
				return err
			}
			entries++
			size += info.Size()
		}
		return nil
	})
	return entries, size, err
}

// walkable resolves a root that is a symbolic link, which a copy follows,
// so that walking it lists the directory the link leads to.
func walkable(root string) string {
	if fi, err := os.Lstat(root); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		if real, err := filepath.EvalSymlinks(root); err == nil {
			return real
		}
	}
	return root
}

func header(name string, fi fs.FileInfo, link string) *tar.Header {
	h := &tar.Header{Name: name, Mode: int64(fi.Mode().Perm()), ModTime: fi.ModTime(), Format: tar.FormatPAX}
	switch {
	case fi.IsDir():
		h.Typeflag, h.Name = tar.TypeDir, name+"/"
	case fi.Mode()&fs.ModeSymlink != 0:
		// A tar link uses slashes, whatever the sender's separator.
		h.Typeflag, h.Linkname = tar.TypeSymlink, filepath.ToSlash(link)
	default:
		h.Typeflag, h.Size = tar.TypeReg, fi.Size()
	}
	return h
}

type counting struct {
	w        io.Writer
	progress Progress
}

func (c counting) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if c.progress != nil && n > 0 {
		c.progress(int64(n), 0)
	}
	return n, err
}

// Send writes roots as one tar, each named after its last path element.
func Send(ctx context.Context, w io.Writer, roots []string, progress Progress) error {
	tw := tar.NewWriter(w)
	done := func() {
		if progress != nil {
			progress(0, 1)
		}
	}
	file := func(name, p string, fi fs.FileInfo) error {
		if err := tw.WriteHeader(header(name, fi, "")); err != nil {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err = io.CopyN(counting{tw, progress}, f, fi.Size()); err != nil {
			return err
		}
		done()
		return nil
	}
	for _, root := range roots {
		fi, err := os.Stat(root)
		if err != nil {
			return err
		}
		name := filepath.Base(root)
		if !fi.IsDir() {
			if err := file(name, root, fi); err != nil {
				return err
			}
			continue
		}
		top := walkable(root)
		err = filepath.WalkDir(top, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if p == top {
				if err := tw.WriteHeader(header(name, fi, "")); err != nil {
					return err
				}
				done()
				return nil
			}
			rel, _ := filepath.Rel(top, p)
			entry := path.Join(name, filepath.ToSlash(rel))
			info, err := d.Info()
			if err != nil {
				return err
			}
			switch {
			case d.IsDir():
				err = tw.WriteHeader(header(entry, info, ""))
			case d.Type()&fs.ModeSymlink != 0:
				var link string
				if link, err = os.Readlink(p); err == nil {
					err = tw.WriteHeader(header(entry, info, link))
				}
			case d.Type().IsRegular():
				return file(entry, p, info)
			default:
				return nil // Devices, FIFOs and sockets stay behind.
			}
			if err == nil {
				done()
			}
			return err
		})
		if err != nil {
			return err
		}
	}
	return tw.Close()
}

// RuleError is a tar that breaks the copy's rules: an unsafe name, an entry
// of a kind that cannot be copied, or other counts than were announced.
type RuleError struct{ Reason string }

func (e *RuleError) Error() string { return e.Reason }

// ConflictError is an entry whose kind differs from what is already at its
// place: a file where a directory is, or the reverse. Dir is true when the
// copy has a directory there.
type ConflictError struct {
	Path string
	Dir  bool
}

func (e *ConflictError) Error() string {
	if e.Dir {
		return e.Path + ": is not a directory, and the copy has a directory of that name"
	}
	return e.Path + ": is a directory, and the copy has a file of that name"
}

// Plan says where a received tree goes. With Into, each top-level entry
// goes inside Dest; otherwise the single top-level entry takes Dest's name.
// Positive Roots, Entries and Size must match the tar exactly.
type Plan struct {
	Dest                 string
	Into                 bool
	Roots, Entries, Size int64
	Progress             Progress
	// Journal, if set, records the stage as it is made and returns what
	// forgets it once the stage is gone.
	Journal func(stage string) (forget func())
	// Root, if set, approves each top-level entry's name: a tar with any
	// other is refused while staging.
	Root func(name string) bool
}

// StagePrefix starts the name of the stage beside a copy's destination,
// as Rex names it.
const StagePrefix = ".rex-fs-"

type entry struct {
	name string // slash-separated, relative to the stage
	hdr  *tar.Header
}

// Staged is a received tree waiting to move into place.
type Staged struct {
	plan    Plan
	dir     string
	forget  func()
	entries []entry
	Roots   int64
}

// Receive reads a whole tar from r into a stage beside the destination, and
// then r up to its end.
func Receive(ctx context.Context, r io.Reader, p Plan) (*Staged, error) {
	parent := p.Dest
	if !p.Into {
		parent = filepath.Dir(p.Dest)
	}
	dir := filepath.Join(parent, StagePrefix+rand.Text())
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Staged{plan: p, dir: dir, forget: func() {}}
	if p.Journal != nil {
		s.forget = p.Journal(dir)
	}
	if err := s.read(ctx, r); err != nil {
		s.Discard()
		return nil, err
	}
	return s, nil
}

func (s *Staged) read(ctx context.Context, r io.Reader) error {
	p := s.plan
	kinds := map[string]byte{}
	var size int64
	tr := tar.NewReader(r)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		name := strings.TrimSuffix(h.Name, "/")
		if name == "" || strings.HasPrefix(name, "/") || path.Clean(name) != name || name == ".." || strings.HasPrefix(name, "../") || strings.Contains(name, "\\") {
			return &RuleError{fmt.Sprintf("entry %q is not a clean relative path", h.Name)}
		}
		if _, dup := kinds[name]; dup {
			return &RuleError{fmt.Sprintf("entry %q appears twice", name)}
		}
		if dir := path.Dir(name); dir == "." {
			s.Roots++
			if p.Root != nil && !p.Root(name) {
				return &RuleError{fmt.Sprintf("entry %q is not one of the names asked for", name)}
			}
		} else if kinds[dir] != tar.TypeDir {
			return &RuleError{fmt.Sprintf("entry %q is not inside a directory of the tar", name)}
		}
		if p.Roots > 0 && s.Roots > p.Roots || p.Entries > 0 && int64(len(s.entries)) >= p.Entries {
			return &RuleError{"the tar holds more entries than announced"}
		}
		target := filepath.Join(s.dir, filepath.FromSlash(name))
		switch h.Typeflag {
		case tar.TypeDir:
			err = os.Mkdir(target, 0o700)
		case tar.TypeReg:
			if size += h.Size; p.Entries > 0 && size > p.Size {
				return &RuleError{"the tar holds more bytes than announced"}
			}
			err = writeFile(target, tr, h, p.Progress)
		case tar.TypeSymlink:
			err = os.Symlink(h.Linkname, target)
		default:
			return &RuleError{fmt.Sprintf("entry %q has type %q, which cannot be copied", name, h.Typeflag)}
		}
		if err != nil {
			return err
		}
		kinds[name] = h.Typeflag
		s.entries = append(s.entries, entry{name, h})
		if p.Progress != nil {
			p.Progress(0, 1)
		}
	}
	if _, err := io.Copy(io.Discard, r); err != nil {
		return err
	}
	if p.Entries > 0 && (s.Roots != p.Roots || int64(len(s.entries)) != p.Entries || size != p.Size) {
		return &RuleError{"the tar does not hold what was announced"}
	}
	if !p.Into && s.Roots != 1 {
		return &RuleError{"a copy that takes the destination's name has one top-level entry"}
	}
	return nil
}

func writeFile(target string, r io.Reader, h *tar.Header, progress Progress) error {
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.CopyN(counting{f, progress}, r, h.Size)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(target, fs.FileMode(h.Mode).Perm())
	}
	if err == nil {
		err = os.Chtimes(target, h.ModTime, h.ModTime)
	}
	return err
}

// RootIsDir reports whether the first top-level entry is a directory.
func (s *Staged) RootIsDir() bool {
	return len(s.entries) > 0 && s.entries[0].hdr.Typeflag == tar.TypeDir
}

func (s *Staged) place(name string) string {
	if s.plan.Into {
		return filepath.Join(s.plan.Dest, filepath.FromSlash(name))
	}
	_, rest, _ := strings.Cut(name, "/")
	return filepath.Join(s.plan.Dest, filepath.FromSlash(rest))
}

// Check finds the first entry whose place holds the other kind. A symbolic
// link where a directory must go counts as a file, so the copy never
// writes through one.
func (s *Staged) Check() error {
	for _, e := range s.entries {
		dst := s.place(e.name)
		fi, err := os.Lstat(dst)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if dir := e.hdr.Typeflag == tar.TypeDir; dir != fi.IsDir() {
			return &ConflictError{dst, dir}
		}
	}
	return nil
}

// Commit moves the tree into place, merging into directories already
// there. It checks first. A directory gets its time as it is reached, so
// one that receives entries ends up with the time they arrived. A directory
// the copy creates gets its mode once everything is inside; one already
// there keeps its own, as with Rex.
func (s *Staged) Commit() error {
	defer s.Discard()
	if err := s.Check(); err != nil {
		return err
	}
	var created []entry
	for _, e := range s.entries {
		dst := s.place(e.name)
		if e.hdr.Typeflag == tar.TypeDir {
			if err := os.Mkdir(dst, 0o700); err == nil {
				created = append(created, e)
			} else if !errors.Is(err, fs.ErrExist) {
				return err
			}
			_ = os.Chtimes(dst, e.hdr.ModTime, e.hdr.ModTime)
			continue
		}
		if err := os.Rename(filepath.Join(s.dir, filepath.FromSlash(e.name)), dst); err != nil {
			return err
		}
	}
	for _, e := range slices.Backward(created) {
		_ = os.Chmod(s.place(e.name), fs.FileMode(e.hdr.Mode).Perm())
	}
	return nil
}

// Discard removes the stage.
func (s *Staged) Discard() {
	_ = os.RemoveAll(s.dir)
	s.forget()
}
