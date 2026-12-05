package loginserver

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeAccounts(t *testing.T, uids map[string]int) {
	t.Helper()
	old := lookupAccount
	lookupAccount = func(name string) (Account, error) {
		uid, ok := uids[name]
		if !ok {
			return Account{}, errors.New("unknown user")
		}
		return Account{Name: name, UID: uid, GID: uid, Home: "/home/" + name}, nil
	}
	t.Cleanup(func() { lookupAccount = old })
}

func loadString(t *testing.T, s string) (*Map, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "accounts.jsonc")
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadAccounts(path)
}

// The messages are Rex's, as its login server prints them at startup.
func TestLoadAccountsErrors(t *testing.T) {
	for file, want := range map[string]string{
		`{"version": 2, "accounts": {}}`:                                                                         `version must be 1 (got 2)`,
		`{"version": 1, "accounts": {}, "extra": 1}`:                                                             `json: unknown field "extra"`,
		`{"version": 1, "accounts": {"bob": {"principals": ["anonymous"], "x": 1}}}`:                             `account "bob": json: unknown field "x"`,
		`{"version": 1, "accounts": {"bob": {"principals": ["peer:abc"]}}}`:                                      `account "bob": invalid identity selector "peer:abc"`,
		`{"version": 1, "accounts": {"bob": {"principals": ["tailscale:"]}}}`:                                    `account "bob": invalid identity selector "tailscale:"`,
		`{"version": 1, "accounts": {"*": {"principals": ["anonymous"]}}}`:                                       `account "*": principal key "anonymous" is not allowed`,
		`{"version": 1, "accounts": {"bob": {"principals": ["anonymous"]}}, "defaults": {"what": "bob"}}`:        `defaults key "what": invalid identity selector "what"`,
		`{"version": 1, "accounts": {"bob": {"principals": ["anonymous"]}}, "defaults": {"anonymous": "carol"}}`: `defaults key "anonymous": account "carol" must be named in accounts`,
		`{"version": 1, "accounts": {"bob": {"principals": "anonymous"}}}`:                                       `account "bob": json: cannot unmarshal string into Go struct field .principals of type []string`,
	} {
		_, err := loadString(t, file)
		if err == nil || !strings.HasSuffix(err.Error(), "accounts.jsonc\": "+want) {
			t.Errorf("%s: got %v, want %s", file, err, want)
		}
	}
	if _, err := loadString(t, "{\n  // comment\n  \"version\": 1,\n  \"accounts\": {\"bob\": {\"principals\": [\"anonymous\"],},},\n}\n"); err != nil {
		t.Errorf("HuJSON with comments and trailing commas: %v", err)
	}
}

func TestResolve(t *testing.T) {
	fakeAccounts(t, map[string]int{"root": 0, "daemon": 1, "alice": 1000, "bob": 1001})
	anon := Caller{Principal: map[string]any{"kind": "anonymous", "display": "anonymous"}}
	root := Caller{Principal: map[string]any{"kind": "peer", "display": "uid 0", "uid": 0}}
	m, err := loadString(t, `{"version":1,"accounts":{"bob":{"principals":["anonymous"]},"alice":{"principals":["anonymous","peer:0"]},"nosuch":{"principals":["anonymous"]}}}`)
	if err != nil {
		t.Fatal(err)
	}
	check := func(c Caller, requested, account, code, msg string) {
		t.Helper()
		a, err := m.Resolve(c, requested)
		var re *ResolveError
		switch {
		case code == "" && err == nil && a.Name == account:
		case code != "" && errors.As(err, &re) && re.Code == code && re.Message == msg:
		default:
			t.Errorf("Resolve(%v, %q) = %v, %v; want %q %q %q", c.Display(), requested, a.Name, err, account, code, msg)
		}
	}
	check(anon, "", "", "account_required", "choose an account: alice, bob, nosuch")
	check(anon, "bob", "bob", "", "")
	check(anon, "root", "", "account_not_permitted", "anonymous may not act as root")
	check(anon, "nosuch", "", "account_unknown", "no account named nosuch")
	check(root, "", "alice", "", "")
	check(root, "bob", "", "account_not_permitted", "uid 0 may not act as bob")

	m, _ = loadString(t, `{"version":1,"accounts":{"*":{"principals":["identified"]},"root":{"principals":["anonymous","peer:0"]}}}`)
	check(anon, "", "", "account_not_listed", "anonymous callers are not in the account policy")
	check(root, "", "", "account_required", "choose an account: root or any regular account by name")
	check(root, "bob", "bob", "", "")
	check(root, "daemon", "", "account_not_permitted", "uid 0 may not act as daemon")

	m, _ = loadString(t, `{"version":1,"accounts":{"bob":{"principals":["anonymous"]},"alice":{"principals":["anonymous"]}},"defaults":{"anonymous":"alice"}}`)
	check(anon, "", "alice", "", "")
	m, _ = loadString(t, `{"version":1,"accounts":{}}`)
	check(root, "", "", "account_not_listed", "uid 0 is not in the account policy")
}
