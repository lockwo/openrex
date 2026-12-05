// Package resume implements OSC 7577. Authentication proves knowledge of a
// pane's token, not that the sender has the rights of a particular process.
package resume

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// maxBody keeps a whole sequence, ESC ] 7577 ; body ESC \, within the
	// 2048 bytes Rex takes.
	maxBody = 2048 - len("\x1b]7577;\x1b\\")
	window  = 60
)

func Token() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// scanner retains only candidate bodies. An oversized or interrupted body is
// never handed to the verifier, even if its retained prefix has a valid MAC.
type scanner struct {
	mode   byte
	prefix int
	body   []byte
}

func (s *scanner) feed(data []byte, receive func([]byte)) {
	const (
		ground = iota
		esc
		prefix
		body
		oscSkip
		stringSkip
		endBody
		endOSC
		endString
	)
	for len(data) > 0 {
		if s.mode == ground {
			i := bytes.IndexByte(data, 27)
			if i < 0 {
				return
			}
			s.mode, data = esc, data[i+1:]
			continue
		}
		c := data[0]
		data = data[1:]
		if c == 0x18 || c == 0x1a {
			s.mode = ground
			continue
		}
		switch s.mode {
		case esc:
			switch c {
			case ']':
				s.mode, s.prefix = prefix, 0
			case 'P', 'X', '^', '_':
				s.mode = stringSkip
			case 27:
			default:
				s.mode = ground
			}
		case prefix:
			if c == "7577;"[s.prefix] {
				s.prefix++
				if s.prefix == len("7577;") {
					s.body = s.body[:0]
					s.mode = body
				}
			} else if c == 7 {
				s.mode = ground
			} else if c == 27 {
				s.mode = endOSC
			} else {
				s.mode = oscSkip
			}
		case body:
			switch c {
			case 7:
				receive(s.body)
				s.mode = ground
			case 27:
				s.mode = endBody
			default:
				if len(s.body) == maxBody {
					s.mode = oscSkip
				} else {
					s.body = append(s.body, c)
				}
			}
		case oscSkip:
			if c == 7 {
				s.mode = ground
			} else if c == 27 {
				s.mode = endOSC
			}
		case stringSkip:
			if c == 27 {
				s.mode = endString
			}
		case endBody, endOSC, endString:
			if c == '\\' {
				if s.mode == endBody {
					receive(s.body)
				}
				s.mode = ground
			} else if s.mode == endString {
				s.mode = stringSkip
			} else if c == ']' {
				s.mode, s.prefix = prefix, 0
			} else if c == 27 {
				s.mode = esc
			} else {
				s.mode = ground
			}
		}
	}
}

type command struct {
	Argv []string
	CWD  string
}

type report struct {
	command
	pid          int
	timestamp    int64
	valid, clear bool
}

func decimal(s string, bits int) (int64, bool) {
	if s == "" || s[0] < '1' || s[0] > '9' {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, bits)
	return n, err == nil
}

func b64(s string) (string, bool) {
	enc := base64.RawStdEncoding.Strict()
	if strings.HasSuffix(s, "=") {
		enc = base64.StdEncoding.Strict()
	}
	b, err := enc.DecodeString(s)
	return string(b), err == nil && utf8.Valid(b) && bytes.IndexFunc(b, unicode.IsControl) < 0
}

func validKey(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return true
}

// An ignored report has no usable owner. An authenticated rejection carries
// the unique PID, so it can invalidate that owner's previous record only.
func parse(b []byte, token string, now int64) (r report) {
	const suffix = len(":mac=") + 2*sha256.Size
	i := len(b) - suffix
	if token == "" || i <= 0 || !bytes.HasPrefix(b[i:], []byte(":mac=")) {
		return
	}
	h := sha256.New()
	h.Write(b[:i+1]) // includes exactly the separator before mac
	h.Write([]byte(token))
	var want [2 * sha256.Size]byte
	hex.Encode(want[:], h.Sum(nil))
	if subtle.ConstantTimeCompare(want[:], b[i+5:]) != 1 {
		return
	}
	body := string(b[:i])
	for p := range strings.SplitSeq(body, ":") {
		k, v, _ := strings.Cut(p, "=")
		switch k {
		case "time":
			n, ok := decimal(v, 64)
			if !ok || n < now-window || n > now+window || (r.timestamp != 0 && r.timestamp != n) {
				return report{}
			}
			r.timestamp = n
		case "pid":
			n, ok := decimal(v, 32)
			if !ok || (r.pid != 0 && r.pid != int(n)) {
				return report{}
			}
			r.pid = int(n)
		}
	}
	if r.timestamp == 0 || r.pid == 0 {
		return report{}
	}
	seen := map[string]bool{"mac": true}
	for p := range strings.SplitSeq(body, ":") {
		k, v, eq := strings.Cut(p, "=")
		if !eq || !validKey(k) || seen[k] {
			return
		}
		seen[k] = true
		for i := range len(v) {
			c := v[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("_.,+/=-", rune(c))) {
				return
			}
		}
		switch k {
		case "argv":
			for arg := range strings.SplitSeq(v, ",") {
				x, ok := b64(arg)
				if !ok {
					return
				}
				r.Argv = append(r.Argv, x)
			}
			name := r.Argv[0]
			if name == "" || (!filepath.IsAbs(name) && (strings.HasPrefix(name, "-") || strings.ContainsAny(name, `/\`) || filepath.VolumeName(name) != "")) {
				return
			}
		case "cwd":
			x, ok := b64(v)
			if !ok || !filepath.IsAbs(x) {
				return
			}
			r.CWD = x
		case "clear":
			if v != "1" {
				return
			}
			r.clear = true
		case "need":
			for key := range strings.SplitSeq(v, ",") {
				switch key {
				case "pid", "time", "mac", "argv", "cwd", "clear", "need":
				default:
					return
				}
			}
		}
	}
	r.valid = (len(r.Argv) > 0) != r.clear
	return
}
