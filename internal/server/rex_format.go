package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/lockwo/openrex/internal/jsonpage"
	rterminal "github.com/lockwo/openrex/internal/rextypes/terminal"
	"github.com/lockwo/openrex/internal/server/ghosttyvt"
)

const formatBlobBytes = 16 << 20
const formatBlobTTL = 5 * time.Minute

type formatBlob struct {
	id      int64
	text    string
	expires time.Time
}

// Like revision 31, keep the four newest paged results per block. Immutable
// entries serve all pages of a capture even while the PTY changes. Blob IDs
// never resolve outside this block or across a block's lifetime.
type formatBlobs struct {
	last    int64
	entries []formatBlob
	bytes   int
	timer   *time.Timer
}

func (b *formatBlobs) shift() {
	b.bytes -= len(b.entries[0].text)
	copy(b.entries, b.entries[1:])
	b.entries[len(b.entries)-1] = formatBlob{}
	b.entries = b.entries[:len(b.entries)-1]
}
func (b *formatBlobs) prune(now time.Time) {
	for len(b.entries) > 0 && !now.Before(b.entries[0].expires) {
		b.shift()
	}
}
func (t *terminal) scheduleBlobExpiry() {
	b := &t.data.blobs
	if len(b.entries) == 0 {
		return
	}
	b.timer = time.AfterFunc(time.Until(b.entries[0].expires), func() { t.mu.Lock(); defer t.mu.Unlock(); b.timer = nil; b.prune(time.Now()); t.scheduleBlobExpiry() })
}
func (t *terminal) storeBlob(text string) int64 {
	b := &t.data.blobs
	now := time.Now()
	b.prune(now)
	for len(b.entries) >= 4 || len(b.entries) > 0 && b.bytes+len(text) > formatBlobBytes {
		b.shift()
	}
	b.last++
	b.entries = append(b.entries, formatBlob{b.last, text, now.Add(formatBlobTTL)})
	b.bytes += len(text)
	if b.timer == nil {
		t.scheduleBlobExpiry()
	}
	return b.last
}
func (t *terminal) rexBlobRead(raw json.RawMessage) (any, error) {
	var in rterminal.BlobReadReq
	if err := rexBlockArgs(terminalCreator, "blob_read", raw, &in); err != nil {
		return nil, err
	}
	if err := rexReadBounds(in.Offset, in.MaxBytes); err != nil {
		return nil, err
	}
	if in.ID > math.MaxInt64 {
		return nil, &fault{404, fmt.Sprintf("not found: result %d", in.ID)}
	}
	p := struct {
		ID               int64
		Offset, MaxBytes int
	}{int64(in.ID), in.Offset, in.MaxBytes}
	t.mu.Lock()
	defer t.mu.Unlock()
	b := &t.data.blobs
	b.prune(time.Now())
	if p.ID == 0 {
		p.ID = b.last
	}
	for _, item := range b.entries {
		if item.id != p.ID {
			continue
		}
		left := item.text[min(len(item.text), p.Offset):]
		lim := min(p.MaxBytes, jsonpage.Max)
		if lim == 0 {
			lim = jsonpage.Default
		}
		n := jsonpage.Prefix(left, lim)
		return struct {
			ID    int64  `json:"id"`
			Data  string `json:"data"`
			Total int    `json:"total"`
			EOF   bool   `json:"eof"`
		}{p.ID, left[:n], len(item.text), n == len(left)}, nil
	}
	if p.ID == 0 {
		return nil, &fault{404, "not found: no result is stored"}
	}
	return nil, &fault{404, fmt.Sprintf("not found: result %d", p.ID)}
}

// rexReadBounds checks a paged read's offset and size as Rex does.
func rexReadBounds(offset, maxBytes int) error {
	switch {
	case offset < 0:
		return &fault{400, fmt.Sprintf("input: validating: offset %d is negative", offset)}
	case maxBytes < 0:
		return &fault{400, fmt.Sprintf("input: validating: max_bytes %d is negative", maxBytes)}
	}
	return nil
}

type formatArgs struct {
	Format          string `json:"format"`
	Trim            bool   `json:"trim"`
	Unwrap          bool   `json:"unwrap"`
	Max             int    `json:"max_bytes"`
	Palette         bool   `json:"extra_palette"`
	Modes           bool   `json:"extra_modes"`
	ScrollingRegion bool   `json:"extra_scrolling_region"`
	Tabstops        bool   `json:"extra_tabstops"`
	PWD             bool   `json:"extra_pwd"`
	Keyboard        bool   `json:"extra_keyboard"`
	Cursor          bool   `json:"extra_cursor"`
	Style           bool   `json:"extra_style"`
	Hyperlink       bool   `json:"extra_hyperlink"`
	Protection      bool   `json:"extra_protection"`
	KittyKeyboard   bool   `json:"extra_kitty_keyboard"`
	Charsets        bool   `json:"extra_charsets"`
}

func (t *terminal) rexFormat(raw json.RawMessage) (any, error) {
	var in rterminal.FormatReq
	if err := rexBlockArgs(terminalCreator, "format", raw, &in); err != nil {
		return nil, err
	}
	p := formatArgs{Format: string(in.Format), Trim: in.Trim, Unwrap: in.Unwrap, Max: in.MaxBytes, Palette: in.ExtraPalette, Modes: in.ExtraModes, ScrollingRegion: in.ExtraScrollingRegion, Tabstops: in.ExtraTabstops, PWD: in.ExtraPWD, Keyboard: in.ExtraKeyboard, Cursor: in.ExtraCursor, Style: in.ExtraStyle, Hyperlink: in.ExtraHyperlink, Protection: in.ExtraProtection, KittyKeyboard: in.ExtraKittyKeyboard, Charsets: in.ExtraCharsets}
	if err := rexReadBounds(0, p.Max); err != nil {
		return nil, err
	}
	var emit, extras uint32
	switch p.Format {
	case "", "text":
	case "vt", "html":
		emit = 1
		if p.Format == "html" {
			emit = 2
		}
		// The extras apply to HTML too: the palette, for one, becomes CSS
		// variables.
		for i, set := range [...]bool{p.Palette, p.Modes, p.ScrollingRegion, p.Tabstops, p.PWD, p.Keyboard, p.Cursor, p.Style, p.Hyperlink, p.Protection, p.KittyKeyboard, p.Charsets} {
			if set {
				extras |= 1 << i
			}
		}
	default:
		return nil, &fault{400, fmt.Sprintf("input: validating: unknown format %q, want \"text\", \"html\", or \"vt\"", p.Format)}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.dataEnsure(); err != nil {
		return nil, err
	}
	limit := formatBlobBytes
	if p.Max == 0 {
		limit = 1 << 20
	}
	text, err := t.data.vt.Format(emit, p.Trim, p.Unwrap, extras, limit)
	if errors.Is(err, ghosttyvt.ErrFormatLimit) {
		return nil, &fault{413, err.Error()}
	}
	if err != nil {
		return nil, err
	}
	// Offsets count bytes in the valid UTF-8 result the JSON client sees.
	text = strings.ToValidUTF8(text, "\uFFFD")
	if len(text) > limit {
		return nil, &fault{413, "formatted terminal exceeds result limit"}
	}
	if p.Max == 0 {
		if jsonpage.Prefix(text, limit) < len(text) {
			return nil, &fault{413, "encoded capture exceeds the reply limit; set max_bytes and use blob_read"}
		}
		return map[string]string{"content": text}, nil
	}
	n := jsonpage.Prefix(text, min(p.Max, jsonpage.Max))
	// Keys in Rex's order.
	out := struct {
		Content string `json:"content"`
		ID      int64  `json:"id,omitempty"`
		Total   int    `json:"total,omitempty"`
		EOF     bool   `json:"eof,omitempty"`
	}{Content: text[:n], Total: len(text), EOF: n == len(text)}
	if !out.EOF {
		out.ID = t.storeBlob(text)
	}
	return out, nil
}
