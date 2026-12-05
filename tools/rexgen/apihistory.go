package main

import (
	"bytes"
	"debug/macho"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/lockwo/openrex/internal/apihistory"
)

// The layouts of Rex 1.0.1's apihistory entries (sdk/compat.Revision, 0x88
// bytes), its jsonchange changes and its compat.Rewrite values, on arm64.
const (
	revisionSize   = 0x88
	revDoc         = 0x08
	revNotes       = 0x18
	revAdded       = 0x28
	revRemovedA    = 0x40
	revRemovedB    = 0x58
	revChanges     = 0x70
	changeOneWay   = 0x30
	changeKind     = 0x38
	changeName     = 0x48
	changeNames    = 0x58
	changePaths    = 0x70
	changeFrom     = 0x88
	changeTo       = 0x98
	rewriteDoc     = 0x08
	rewriteNames   = 0x18
	rewriteUpgrade = 0x30
	rewriteDowngr  = 0x38
)

// apiHistory writes Rex's API history, as the reference server builds it
// in memory, to out. Rex builds the table at init time, so rexgen runs a
// re-signed copy of the binary under lldb until it first writes, saves the
// modified memory as a core file and decodes the table from it. macOS only:
// it needs lldb and codesign.
func apiHistory(rex, out string) error {
	dir, err := os.MkdirTemp("", "rexgen-apihistory")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	bin := filepath.Join(dir, "rex")
	b, err := os.ReadFile(rex)
	if err != nil {
		return err
	}
	if err = os.WriteFile(bin, b, 0700); err != nil {
		return err
	}
	ent := filepath.Join(dir, "debug.plist")
	if err = os.WriteFile(ent, []byte(`<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>`), 0600); err != nil {
		return err
	}
	if o, err := exec.Command("codesign", "-f", "-s", "-", "--entitlements", ent, bin).CombinedOutput(); err != nil {
		return fmt.Errorf("codesign: %v: %s", err, o)
	}
	core := filepath.Join(dir, "rex.core")
	o, err := exec.Command("lldb", "-b", "-o", "settings set target.disable-aslr true", "-o", "breakpoint set -n write", "-o", "run",
		"-o", "process save-core -s modified-memory "+core, "-o", "kill", "--", bin, "version").CombinedOutput()
	if err != nil {
		return fmt.Errorf("lldb: %v: %s", err, o)
	}
	img, err := newImage(bin, core)
	if err != nil {
		return fmt.Errorf("lldb did not save a core: %v: %s", err, o)
	}
	defer img.close()
	h, err := img.history()
	if err != nil {
		return err
	}
	// rex version prints the same range; the table must agree.
	ver, err := exec.Command(rex, "version").Output()
	if err != nil {
		return err
	}
	m := regexp.MustCompile(`api: revision (\d+) \(supports (\d+) to (\d+)\)`).FindSubmatch(ver)
	if m == nil {
		return errors.New("rex version does not report its API revisions")
	}
	if cur, _ := strconv.Atoi(string(m[1])); cur != h.Current {
		return fmt.Errorf("the table ends at revision %d, but rex version reports %d", h.Current, cur)
	}
	if lo, _ := strconv.Atoi(string(m[2])); lo != h.Min {
		return fmt.Errorf("the table starts at revision %d, but rex version reports %d", h.Min, lo)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "\t")
	if err = enc.Encode(h); err != nil {
		return err
	}
	return os.WriteFile(out, buf.Bytes(), 0644)
}

type image struct {
	bin, core *macho.File
}

func newImage(bin, core string) (*image, error) {
	b, err := macho.Open(bin)
	if err != nil {
		return nil, err
	}
	c, err := macho.Open(core)
	if err != nil {
		b.Close()
		return nil, err
	}
	return &image{b, c}, nil
}
func (m *image) close() { m.bin.Close(); m.core.Close() }

// read returns n bytes at addr: from the core where the process wrote
// them, else from the binary's file-backed sections.
func (m *image) read(addr, n uint64) ([]byte, error) {
	buf := make([]byte, n)
	for _, l := range m.core.Loads {
		if s, ok := l.(*macho.Segment); ok && addr >= s.Addr && addr+n <= s.Addr+s.Filesz {
			_, err := s.ReadAt(buf, int64(addr-s.Addr))
			return buf, err
		}
	}
	for _, s := range m.bin.Sections {
		if addr >= s.Addr && addr+n <= s.Addr+s.Size && s.Offset != 0 {
			_, err := s.ReadAt(buf, int64(addr-s.Addr))
			return buf, err
		}
	}
	return nil, fmt.Errorf("address %#x is not mapped", addr)
}
func (m *image) word(addr uint64) (uint64, error) {
	b, err := m.read(addr, 8)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b), nil
}
func (m *image) str(addr uint64) (string, error) {
	p, err := m.word(addr)
	if err != nil {
		return "", err
	}
	n, err := m.word(addr + 8)
	if err != nil || n == 0 {
		return "", err
	}
	if n > 1<<20 {
		return "", fmt.Errorf("string at %#x is %d bytes long", addr, n)
	}
	b, err := m.read(p, n)
	return string(b), err
}

// slice returns the slice header at addr's pointer and length.
func (m *image) slice(addr uint64) (uint64, uint64, error) {
	p, err := m.word(addr)
	if err != nil {
		return 0, 0, err
	}
	n, err := m.word(addr + 8)
	return p, n, err
}
func (m *image) strings(addr uint64) ([]string, error) {
	p, n, err := m.slice(addr)
	if err != nil {
		return nil, err
	}
	var out []string
	for i := range n {
		s, err := m.str(p + 16*i)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// table finds revision 0's entry: its doc is "first documented revision".
func (m *image) table() (uint64, error) {
	const first = "first documented revision"
	var target uint64
	for _, s := range m.bin.Sections {
		if s.Name != "__rodata" {
			continue
		}
		data, err := s.Data()
		if err != nil {
			return 0, err
		}
		i := bytes.Index(data, []byte(first))
		if i < 0 {
			break
		}
		target = s.Addr + uint64(i)
	}
	if target == 0 {
		return 0, errors.New("the binary has no API history")
	}
	for _, l := range m.core.Loads {
		s, ok := l.(*macho.Segment)
		if !ok || s.Filesz < 16 {
			continue
		}
		data := make([]byte, s.Filesz)
		if _, err := s.ReadAt(data, 0); err != nil {
			continue
		}
		for off := uint64(8); off+16 <= uint64(len(data)); off += 8 {
			if binary.LittleEndian.Uint64(data[off:]) == target && binary.LittleEndian.Uint64(data[off+8:]) == uint64(len(first)) && binary.LittleEndian.Uint64(data[off-8:]) == 0 {
				// A copy of revision 0 alone is not the table: the
				// table's next entry is revision 1.
				base := s.Addr + off - revDoc
				if next, err := m.word(base + revisionSize); err == nil && next == 1 {
					return base, nil
				}
			}
		}
	}
	return 0, errors.New("the API history table is not in the core")
}

func (m *image) history() (apihistory.History, error) {
	var h apihistory.History
	base, err := m.table()
	if err != nil {
		return h, err
	}
	for i := uint64(0); ; i++ {
		e := base + i*revisionSize
		at, err := m.word(e)
		if err != nil || at != i {
			break
		}
		doc, err := m.str(e + revDoc)
		if err != nil || doc == "" {
			break
		}
		r := apihistory.Revision{At: int(at), Doc: doc}
		if r.Notes, err = m.str(e + revNotes); err != nil {
			return h, err
		}
		if r.Added, err = m.strings(e + revAdded); err != nil {
			return h, err
		}
		for _, off := range []uint64{revRemovedA, revRemovedB} {
			if _, n, err := m.slice(e + off); err != nil || n != 0 {
				return h, fmt.Errorf("revision %d has entries of a kind rexgen does not know (at +%#x)", at, off)
			}
		}
		p, n, err := m.slice(e + revChanges)
		if err != nil {
			return h, err
		}
		for j := range n {
			data, err := m.word(p + 16*j + 8)
			if err != nil {
				return h, err
			}
			c, err := m.change(int(at), data)
			if err != nil {
				return h, fmt.Errorf("revision %d change %d: %w", at, j, err)
			}
			r.Changes = append(r.Changes, c)
		}
		h.Revisions = append(h.Revisions, r)
	}
	if len(h.Revisions) < 2 {
		return h, errors.New("the API history table is too short")
	}
	h.Min, h.Current = h.Revisions[0].At, h.Revisions[len(h.Revisions)-1].At
	return h, nil
}

// change decodes one change: a jsonchange hide or rename, or a rewrite
// that only documents a change in behavior.
func (m *image) change(at int, data uint64) (apihistory.Change, error) {
	var c apihistory.Change
	kind, err := m.str(data + changeKind)
	if err == nil && (kind == "hide" || kind == "rename") {
		c.Kind = kind
		if c.Name, err = m.str(data + changeName); err != nil {
			return c, err
		}
		if _, n, err := m.slice(data + changeNames); err != nil || n != 0 {
			return c, errors.New("a change for several messages, which rexgen does not know")
		}
		if oneWay, err := m.word(data + changeOneWay); err != nil || oneWay&0xff != 0 {
			return c, errors.New("a change that applies in one direction only, which rexgen does not know")
		}
		if kind == "hide" {
			c.Paths, err = m.strings(data + changePaths)
		} else {
			if c.From, err = m.str(data + changeFrom); err == nil {
				c.To, err = m.str(data + changeTo)
			}
		}
		return c, err
	}
	if v, err := m.word(data); err != nil || v != uint64(at) {
		return c, errors.New("neither a jsonchange nor a rewrite")
	}
	c.Kind = "rewrite"
	if c.Doc, err = m.str(data + rewriteDoc); err != nil {
		return c, err
	}
	if c.Names, err = m.strings(data + rewriteNames); err != nil {
		return c, err
	}
	for _, off := range []uint64{rewriteUpgrade, rewriteDowngr} {
		if fn, err := m.word(data + off); err != nil || fn != 0 {
			return c, fmt.Errorf("rewrite %q translates messages in code, which rexgen cannot port", c.Doc)
		}
	}
	return c, nil
}
