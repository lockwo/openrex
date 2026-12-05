// Package clipboard handles program-copied terminal text. It does not access an
// operating system clipboard, answer queries, or process replayed scrollback.
package clipboard

import (
	"bytes"
	"encoding/base64"
	"unicode/utf8"
)

// The stock server accepts a padded OSC 52 write of 6 MiB minus three
// decoded bytes and discards the entire sequence at the next size up.
const maxEncoded = (8 << 20) - 4

const (
	ground = iota
	escape
	prefix
	selection
	separator
	payload
	skippedOSC
	skippedString
	terminator
)

// Parser recognizes seven-bit OSC 52 with BEL or ST termination. Like Rex,
// an empty or single-byte selection names the same program-copy destination.
// MIME transfers, DCS passthrough, C1 introducers and clipboard queries are
// deliberately not implemented. Invalid writes never replace a valid copy.
type Parser struct {
	state, matched int
	buf            []byte
}

func (p *Parser) Feed(data []byte, copied func(string)) {
	for len(data) > 0 {
		switch p.state {
		case ground:
			i := bytes.IndexByte(data, 0x1b)
			if i < 0 {
				return
			}
			p.state, data = escape, data[i+1:]
			continue
		case payload, skippedOSC, skippedString:
			i := bytes.IndexAny(data, "\a\x1b\x18\x1a")
			if i < 0 {
				i = len(data)
			}
			if p.state == payload {
				if i > maxEncoded-len(p.buf) {
					p.buf, p.state = nil, skippedOSC
				} else {
					p.buf = append(p.buf, data[:i]...)
				}
			}
			data = data[i:]
			if len(data) == 0 {
				return
			}
		}
		c := data[0]
		data = data[1:]
		switch {
		case c == 0x18 || c == 0x1a:
			*p = Parser{}
		case p.state == terminator:
			// Only a DCS, SOS, PM or APC string gets here: ST ends it, and any
			// other escape stays inside it.
			switch c {
			case '\\':
				*p = Parser{}
			case 0x1b:
			default:
				p.state = skippedString
			}
		case p.state == escape:
			p.afterEscape(c)
		case c == 0x1b:
			// As in Ghostty's parser, ESC ends an OSC and dispatches it,
			// whatever follows, and begins the next sequence.
			switch p.state {
			case skippedString:
				p.state = terminator
			case payload:
				p.finish(copied)
				*p = Parser{state: escape}
			default:
				*p = Parser{state: escape}
			}
		case c == '\a':
			if p.state != skippedString {
				if p.state == payload {
					p.finish(copied)
				}
				*p = Parser{}
			}
		case p.state == prefix:
			if c != "52;"[p.matched] {
				p.state = skippedOSC
			} else if p.matched++; p.matched == 3 {
				p.state = selection
			}
		case p.state == selection:
			switch {
			case c == ';':
				p.state = payload
			case c >= '!' && c <= '~':
				p.state = separator
			default:
				p.state = skippedOSC
			}
		case p.state == separator:
			if c == ';' {
				p.state = payload
			} else {
				p.state = skippedOSC
			}
		}
	}
}

func (p *Parser) afterEscape(c byte) {
	switch c {
	case ']':
		p.state, p.matched = prefix, 0
	case 'P', 'X', '^', '_':
		p.state = skippedString
	case 0x1b:
		p.state = escape
	default:
		p.state = ground
	}
}

func (p *Parser) finish(copied func(string)) {
	b := p.buf
	if len(b) == 0 || b[0] == '?' {
		return
	}
	enc := base64.RawStdEncoding
	if bytes.IndexByte(b, '=') >= 0 {
		enc = base64.StdEncoding
	}
	// Decoded bytes never overtake the input. Do not retain the encoded
	// buffer after the terminator, especially for a large rejected write.
	n, err := enc.Decode(b, b)
	if err == nil && n != 0 && utf8.Valid(b[:n]) {
		copied(string(b[:n]))
	}
}
