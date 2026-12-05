// Package rexnorm normalizes Rex control protocol messages and CLI output
// for differential comparison between the reference Rex server and
// OpenRex. tests/audit and tests/fuzzseq share it.
package rexnorm

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Normalizer rewrites what a Rex server says so two servers' answers can be
// compared: IDs become aliases numbered by first appearance, and times,
// pids, paths, hashes, versions, tokens and generated labels become fixed
// words. One Normalizer keeps its aliases across every call.
type Normalizer struct {
	ids        map[string]string
	n          int
	roots      []string
	user, host string
}

// New returns a Normalizer that writes ROOT for each of roots and USER
// and HOST for the account and machine names.
func New(roots []string, user, host string) *Normalizer {
	return &Normalizer{ids: map[string]string{}, roots: roots, user: user, host: host}
}
func (n *Normalizer) alias(id, kind string) string {
	if a, ok := n.ids[id]; ok {
		return a
	}
	n.n++
	a := fmt.Sprintf("%s:ID%d", kind, n.n)
	n.ids[id] = a
	return a
}

var (
	reID       = regexp.MustCompile(`\b(session|window|block|client|layer|host|pairing|device|hostapp|ticket|data|connection|host_key)[:]([0-9a-fA-F-]{8,}|nodekey:[0-9a-f]{64})`)
	reUUID     = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	reTime     = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})\b`)
	reHash40   = regexp.MustCompile(`\b[0-9a-f]{40}\b`)
	reHash64   = regexp.MustCompile(`\b[0-9a-f]{64}\b`)
	reNodekey  = regexp.MustCompile(`\bnodekey:[0-9a-f]{64}\b`)
	reTicket   = regexp.MustCompile(`\b[A-Za-z0-9_-]{22,}\b`)
	reShortID  = regexp.MustCompile(`^[0-9a-f]{6}$`)
	reCTime    = regexp.MustCompile(`\b[A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}\b`)
	reTTY      = regexp.MustCompile(`\b(ttys|pts/|tty)\d+\b`)
	reInstance = regexp.MustCompile(`\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	reJSONVerb = regexp.MustCompile(`json: (?:cannot|unable to) (un)?marshal`)
)

var reGenLabel = regexp.MustCompile(`^[a-z]+-[a-z]+$`)

// reRequestID is a request ID the audit client made: a per-connection
// number and the method.
var reRequestID = regexp.MustCompile(`^audit-\d+-(.+)$`)
var reIDLabel = regexp.MustCompile(`\b(Window|Block|Session|Layer) [0-9a-f]{8}\b`)

// Str normalizes one string found under the JSON key key.
func (n *Normalizer) Str(key, s string) string {
	if key == "label" && reGenLabel.MatchString(s) {
		return "GEN-LABEL"
	}
	if strings.HasPrefix(s, "rex://pair?") {
		return pairingLink(s)
	}
	if m := reRequestID.FindStringSubmatch(s); m != nil {
		return "REQ:" + m[1]
	}
	s = reIDLabel.ReplaceAllString(s, "$1 ID")
	for _, r := range n.roots {
		s = strings.ReplaceAll(s, r, "ROOT")
	}
	if n.user != "" {
		s = strings.ReplaceAll(s, n.user, "USER")
	}
	if n.host != "" {
		s = regexp.MustCompile(`\b`+regexp.QuoteMeta(n.host)+`\b`).ReplaceAllString(s, "HOST")
	}
	// Rex's JSON library words its errors "cannot" or "unable to" at random,
	// chosen once per process, so neither wording can be matched.
	s = reJSONVerb.ReplaceAllString(s, "json: cannot ${1}marshal")
	s = reNodekey.ReplaceAllStringFunc(s, func(m string) string { return n.alias(m, "nodekey") })
	s = reID.ReplaceAllStringFunc(s, func(m string) string {
		kind := strings.SplitN(m, ":", 2)[0]
		return n.alias(m, kind)
	})
	s = reUUID.ReplaceAllStringFunc(s, func(m string) string { return n.alias(m, "uuid") })
	s = reTime.ReplaceAllString(s, "TIME")
	s = reTTY.ReplaceAllString(s, "TTY")
	s = reCTime.ReplaceAllString(s, "TIME")
	s = reHash64.ReplaceAllString(s, "HASH")
	s = reHash40.ReplaceAllString(s, "HASH")
	switch key {
	case "pid", "process_pid", "child_pid", "server_pid":
		return s
	case "ticket":
		// Data tickets are random.
		return "TOKEN"
	case "value":
		// A completion's short ID: the end of a random UUID.
		if reShortID.MatchString(s) {
			return "SHORTID"
		}
	case "version", "rex_version", "cli_version":
		return "VER"
	case "commit":
		return "COMMIT"
	case "built_at":
		return "TIME"
	}
	if len(s) > 30 && reTicket.MatchString(s) && !strings.ContainsAny(s, " /") {
		// long base64-ish token (ticket, reconnect key)
		if reTicket.FindString(s) == s {
			return "TOKEN"
		}
	}
	return s
}

var numKeys = map[string]bool{"pid": true, "process_pid": true, "child_pid": true, "server_pid": true, "started_unix": true, "seq": true}

// Raw normalizes a JSON document keeping key order.
func (n *Normalizer) Raw(b json.RawMessage) json.RawMessage {
	var sb strings.Builder
	dec := json.NewDecoder(strings.NewReader(string(b)))
	n.walk(dec, &sb, "")
	return sortIDCompletions(json.RawMessage(sb.String()))
}

// sortIDCompletions sorts the id-form entries of target.complete results.
// They complete random UUID suffixes, so their order is random; the
// entries compare as a set.
func sortIDCompletions(b json.RawMessage) json.RawMessage {
	const marker = `"completions":[`
	i := strings.Index(string(b), marker)
	if i < 0 {
		return b
	}
	start := i + len(marker) - 1
	var items []json.RawMessage
	dec := json.NewDecoder(strings.NewReader(string(b[start:])))
	if dec.Decode(&items) != nil {
		return b
	}
	end := start + int(dec.InputOffset())
	isID := func(e json.RawMessage) bool { return strings.Contains(string(e), `"form":"id"`) }
	for j := 0; j < len(items); {
		k := j
		for k < len(items) && isID(items[k]) {
			k++
		}
		if k > j {
			run := items[j:k]
			sort.Slice(run, func(a, c int) bool { return string(run[a]) < string(run[c]) })
			j = k
		} else {
			j++
		}
	}
	parts := make([]string, len(items))
	for j, e := range items {
		parts[j] = string(e)
	}
	return json.RawMessage(string(b[:start]) + "[" + strings.Join(parts, ",") + "]" + string(b[end:]))
}
func (n *Normalizer) walk(d *json.Decoder, sb *strings.Builder, key string) {
	t, err := d.Token()
	if err != nil {
		sb.WriteString("null")
		return
	}
	switch tok := t.(type) {
	case json.Delim:
		if tok == '{' {
			sb.WriteByte('{')
			first := true
			for d.More() {
				k, _ := d.Token()
				if !first {
					sb.WriteByte(',')
				}
				first = false
				kb, _ := json.Marshal(k)
				sb.Write(kb)
				sb.WriteByte(':')
				n.walk(d, sb, k.(string))
			}
			_, _ = d.Token()
			sb.WriteByte('}')
		} else {
			sb.WriteByte('[')
			first := true
			for d.More() {
				if !first {
					sb.WriteByte(',')
				}
				first = false
				n.walk(d, sb, key)
			}
			_, _ = d.Token()
			sb.WriteByte(']')
		}
	case string:
		kb, _ := json.Marshal(n.Str(key, tok))
		sb.Write(kb)
	case float64:
		if numKeys[key] {
			sb.WriteString(`"PID"`)
		} else {
			kb, _ := json.Marshal(tok)
			sb.Write(kb)
		}
	default:
		kb, _ := json.Marshal(tok)
		sb.Write(kb)
	}
}

// pairingLink shows a pairing link by its parts. Each server has keys of
// its own and each link a new token, so the link shows the kind and size
// of each, the address's version and the relays it names, sorted, since a
// server lists the nearest first.
func pairingLink(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return "BAD-LINK"
	}
	q := u.Query()
	var keys []string
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		v := q.Get(k)
		switch k {
		case "a":
			v = pairingAddress(v)
		case "t":
			if b, err := base64.RawURLEncoding.DecodeString(v); err == nil {
				v = fmt.Sprintf("TOKEN(%d bytes)", len(b))
			} else {
				v = "BAD-TOKEN"
			}
		}
		parts = append(parts, k+"="+v)
	}
	return "rex://pair?" + strings.Join(parts, "&")
}

// pairingAddress shows a tunnel address: "rx", the base64url of a version
// byte and fields, each a number, a length and the value.
func pairingAddress(a string) string {
	rest, ok := strings.CutPrefix(a, "rx")
	b, err := base64.RawURLEncoding.DecodeString(rest)
	if !ok || err != nil || len(b) == 0 {
		return "BAD-ADDRESS"
	}
	out := fmt.Sprintf("ADDRESS(v%d", b[0])
	for b = b[1:]; len(b) > 0; {
		if len(b) < 2 || len(b) < 2+int(b[1]) {
			return out + " CUT-SHORT)"
		}
		f, v := b[0], b[2:2+int(b[1])]
		b = b[2+len(v):]
		if f != 4 || len(v)%2 != 0 {
			out += fmt.Sprintf(" %d:%d bytes", f, len(v))
			continue
		}
		var relays []int
		for i := 0; i < len(v); i += 2 {
			relays = append(relays, int(binary.BigEndian.Uint16(v[i:])))
		}
		sort.Ints(relays)
		out += fmt.Sprintf(" 4:relays %v", relays)
	}
	return out + ")"
}
