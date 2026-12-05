package loginserver

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"os"
	"os/user"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/tailscale/hujson"
)

// AnyAccount is the accounts file's name for every regular account.
const AnyAccount = "*"

// regularUID is the lowest user ID of a regular account, which "*" covers.
const regularUID = 1000

// selector matches callers: one entry of an account's principals, or a key
// of defaults.
type selector struct {
	raw  string
	kind int
	arg  string // the login, tag or user ID
	uid  int
}

const (
	selLogin      = iota // tailscale:LOGIN
	selTag               // tailscale:tag:NAME
	selAnyLogin          // tailscale:*
	selAnyTag            // tailscale:tag:*
	selPeer              // peer:UID
	selIdentified        // identified
	selAnonymous         // anonymous
)

// specificity orders defaults: a login or user ID first, then a tag, then a
// Tailscale wildcard, then identified, then anonymous.
func (s selector) specificity() int {
	switch s.kind {
	case selLogin, selPeer:
		return 0
	case selTag:
		return 1
	case selAnyLogin, selAnyTag:
		return 2
	case selIdentified:
		return 3
	}
	return 4
}

func parseSelector(raw string) (selector, error) {
	s := selector{raw: raw}
	bad := fmt.Errorf("invalid identity selector %q", raw)
	switch {
	case raw == "identified":
		s.kind = selIdentified
	case raw == "anonymous":
		s.kind = selAnonymous
	case strings.HasPrefix(raw, "peer:"):
		n, err := strconv.ParseUint(raw[len("peer:"):], 10, 32)
		if err != nil {
			return s, bad
		}
		s.kind, s.uid = selPeer, int(n)
	case raw == "tailscale:*":
		s.kind = selAnyLogin
	case raw == "tailscale:tag:*":
		s.kind = selAnyTag
	case strings.HasPrefix(raw, "tailscale:tag:"):
		s.kind, s.arg = selTag, raw[len("tailscale:"):]
		if s.arg == "tag:" {
			return s, bad
		}
	case strings.HasPrefix(raw, "tailscale:"):
		s.kind, s.arg = selLogin, raw[len("tailscale:"):]
		if s.arg == "" {
			return s, bad
		}
	default:
		return s, bad
	}
	return s, nil
}

// Caller is who connected, as the login server identified them.
type Caller struct {
	Principal map[string]any
}

func (c Caller) kind() string { s, _ := c.Principal["kind"].(string); return s }

// Display names the caller in messages and logs.
func (c Caller) Display() string { s, _ := c.Principal["display"].(string); return s }

func (c Caller) anonymous() bool { return c.kind() == "anonymous" }

func (c Caller) uid() (int, bool) {
	switch v := c.Principal["uid"].(type) {
	case int:
		return v, true
	case uint32:
		return int(v), true
	case float64:
		return int(v), true
	}
	return 0, false
}

func (c Caller) tags() []string {
	switch v := c.Principal["tags"].(type) {
	case []string:
		return v
	case []any:
		var out []string
		for _, t := range v {
			if s, ok := t.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func (s selector) matches(c Caller) bool {
	switch s.kind {
	case selAnonymous:
		return c.anonymous()
	case selIdentified:
		return !c.anonymous()
	case selPeer:
		uid, ok := c.uid()
		return c.kind() == "peer" && ok && uid == s.uid
	}
	if c.kind() != "tailscale" {
		return false
	}
	tags := c.tags()
	switch s.kind {
	case selAnyTag:
		return len(tags) > 0
	case selTag:
		return slices.Contains(tags, s.arg)
	case selAnyLogin:
		return len(tags) == 0
	case selLogin:
		login, _ := c.Principal["login_name"].(string)
		return len(tags) == 0 && login == s.arg
	}
	return false
}

// Map is a loaded accounts file.
type Map struct {
	Path     string
	accounts map[string][]selector
	defaults []defaultRule
}

type defaultRule struct {
	sel     selector
	account string
}

// LoadAccounts reads and checks an accounts file.
func LoadAccounts(path string) (*Map, error) {
	m, err := loadAccounts(path)
	if err != nil {
		return nil, fmt.Errorf("load %q: %w", path, err)
	}
	return m, nil
}

func loadAccounts(path string) (*Map, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	std, err := hujson.Standardize(data)
	if err != nil {
		return nil, err
	}
	var file struct {
		Version  int                       `json:"version"`
		Accounts map[string]jsontext.Value `json:"accounts"`
		Defaults jsontext.Value            `json:"defaults"`
	}
	if err := decodeStrict(std, &file); err != nil {
		return nil, err
	}
	if file.Version != 1 {
		return nil, fmt.Errorf("version must be 1 (got %d)", file.Version)
	}
	m := &Map{Path: path, accounts: map[string][]selector{}}
	for name, raw := range file.Accounts {
		var entry struct {
			Principals []string `json:"principals"`
		}
		if err := decodeStrict(raw, &entry); err != nil {
			return nil, fmt.Errorf("account %q: %w", name, err)
		}
		sels := make([]selector, 0, len(entry.Principals))
		for _, p := range entry.Principals {
			s, err := parseSelector(p)
			if err != nil {
				return nil, fmt.Errorf("account %q: %w", name, err)
			}
			if name == AnyAccount && s.kind == selAnonymous {
				return nil, fmt.Errorf("account %q: principal key %q is not allowed", name, p)
			}
			sels = append(sels, s)
		}
		m.accounts[name] = sels
	}
	if len(file.Defaults) > 0 && !bytes.Equal(bytes.TrimSpace(file.Defaults), []byte("null")) {
		// Defaults keep the file's order, which breaks ties.
		dec := jsontext.NewDecoder(bytes.NewReader(file.Defaults))
		if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '{' {
			var probe map[string]string
			if err := json.Unmarshal(file.Defaults, &probe); err != nil {
				return nil, err
			}
			return nil, errors.New("defaults must be an object")
		}
		for dec.PeekKind() != '}' {
			k, err := dec.ReadToken()
			if err != nil {
				return nil, err
			}
			key := k.String()
			v, err := dec.ReadValue()
			if err != nil {
				return nil, err
			}
			var account string
			if err := json.Unmarshal(v, &account); err != nil {
				return nil, fmt.Errorf("defaults key %q: %w", key, err)
			}
			s, err := parseSelector(key)
			if err != nil {
				return nil, fmt.Errorf("defaults key %q: %w", key, err)
			}
			if _, ok := m.accounts[account]; !ok || account == AnyAccount {
				return nil, fmt.Errorf("defaults key %q: account %q must be named in accounts", key, account)
			}
			m.defaults = append(m.defaults, defaultRule{s, account})
		}
	}
	return m, nil
}

func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// Account is an operating system account a caller may use.
type Account struct {
	Name     string
	UID, GID int
	Home     string
}

// lookupAccount finds an account by name. It is a variable for tests.
var lookupAccount = func(name string) (Account, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return Account{}, err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return Account{Name: u.Username, UID: uid, GID: gid, Home: u.HomeDir}, nil
}

// ResolveError is why a caller gets no account: an HTTP status, a code for
// clients and a message.
type ResolveError struct {
	Status   int
	Code     string
	Message  string
	Accounts []string // for account_required
	AnyAcct  bool     // account_required with "*"
	Listed   bool     // account_not_listed, whose log names the file
}

func (e *ResolveError) Error() string { return e.Message }

// permits reports whether an entry of account matches c. Anonymous callers
// never use root, whatever the file says.
func (m *Map) permits(account string, c Caller) bool {
	if account == "root" && c.anonymous() {
		return false
	}
	for _, s := range m.accounts[account] {
		if s.matches(c) {
			return true
		}
	}
	return false
}

// Resolve picks the account that caller c uses, given the account it asked
// for, which may be empty.
func (m *Map) Resolve(c Caller, requested string) (Account, error) {
	who := c.Display()
	if requested != "" {
		named := requested != AnyAccount && m.permits(requested, c)
		if !named && requested != AnyAccount && m.permits(AnyAccount, c) {
			if a, err := lookupAccount(requested); err == nil && a.UID >= regularUID {
				return a, nil
			}
		}
		if !named {
			return Account{}, &ResolveError{Status: 403, Code: "account_not_permitted", Message: fmt.Sprintf("%s may not act as %s", who, requested)}
		}
		a, err := lookupAccount(requested)
		if err != nil {
			return Account{}, &ResolveError{Status: 400, Code: "account_unknown", Message: fmt.Sprintf("no account named %s", requested)}
		}
		return a, nil
	}
	var allowed []string
	for name := range m.accounts {
		if name != AnyAccount && m.permits(name, c) {
			allowed = append(allowed, name)
		}
	}
	sort.Strings(allowed)
	anyAcct := m.permits(AnyAccount, c)
	if len(allowed) == 0 && !anyAcct {
		msg := who + " is not in the account policy"
		if c.anonymous() {
			msg = "anonymous callers are not in the account policy"
		}
		return Account{}, &ResolveError{Status: 403, Code: "account_not_listed", Message: msg, Listed: true}
	}
	best := -1
	choice := ""
	for _, d := range m.defaults {
		if d.sel.matches(c) && (best < 0 || d.sel.specificity() < best) {
			best, choice = d.sel.specificity(), d.account
		}
	}
	if choice != "" {
		return m.Resolve(c, choice)
	}
	var existing []Account
	for _, name := range allowed {
		if a, err := lookupAccount(name); err == nil {
			existing = append(existing, a)
		}
	}
	if len(existing) == 1 && !anyAcct {
		return existing[0], nil
	}
	msg := "choose an account: " + strings.Join(allowed, ", ")
	if anyAcct {
		if len(allowed) == 0 {
			msg = "choose an account: any regular account by name"
		} else {
			msg = "choose an account: " + strings.Join(allowed, ", ") + " or any regular account by name"
		}
	}
	if allowed == nil {
		allowed = []string{}
	}
	return Account{}, &ResolveError{Status: 400, Code: "account_required", Message: msg, Accounts: allowed, AnyAcct: anyAcct}
}
