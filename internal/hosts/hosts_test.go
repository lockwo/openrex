package hosts

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestCheckEndpoint(t *testing.T) {
	for _, ok := range []string{"studio.tail1234.ts.net", "192.168.1.20:7297", "[::1]", "user@host", "https://x/path", "https://u@x", "HTTPS://x", "ssh://u@x:22", "ssh://x/path", "unix:///tmp/rex.sock", "UNIX:///x", "unix:////x", "/tmp/rex.sock", `\\.\pipe\rex`, "npipe:////./pipe/rex"} {
		if err := CheckEndpoint(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for in, want := range map[string]string{
		"":                  "server endpoint is empty",
		"tcp://1.2.3.4:5":   `unsupported server endpoint scheme "tcp"`,
		"ftp://x?q":         `server endpoint "ftp://x?q" must not include a query or fragment`,
		"has space":         `parsing server endpoint "has space": parse "https://has space": invalid character " " in host name`,
		"x/path":            `server endpoint "x/path" must be an absolute path or unix/http(s) URL`,
		"x:":                `server endpoint "x:" must be an absolute path or unix/http(s) URL`,
		":80":               `server endpoint ":80" must include a host`,
		"http://":           `server endpoint "http://" must include a host`,
		"http://u:p@x":      `server endpoint "http://u:p@x" must not include a password`,
		"ssh://":            `ssh endpoint "ssh://" must include a host`,
		"ssh://x#f":         `ssh endpoint "ssh://x#f" must not include a query or fragment`,
		"unix://":           `Unix server endpoint "unix://" must contain an absolute path`,
		"unix://relative":   `Unix server endpoint "unix://relative" must not include a host`,
		"unix://u@/x":       `server endpoint "unix://u@/x" must not include user information`,
		"unix:relative":     `parsing server endpoint "unix:relative": parse "https://unix:relative": invalid port ":relative" after host`,
		"npipe://x":         `named pipe endpoint "npipe://x" must not include a host, user information, a query, or a fragment`,
		"npipe:///x":        `named pipe endpoint "npipe:///x" must use npipe:////./pipe/<name> or \\.\pipe\<name>`,
		"npipe:////./pipe/": `named pipe endpoint "npipe:////./pipe/" requires a non-empty name without separators`,
	} {
		if err := CheckEndpoint(in); err == nil || err.Error() != want {
			t.Errorf("%q: got %v, want %s", in, err, want)
		}
	}
}

func TestDecodeRecord(t *testing.T) {
	r, err := DecodeRecord(json.RawMessage(`{"label":"<b>&","endpoints":["x"],"x_custom":{"a": 1},"id":"host:6F1C1D4E-2B7A-5C39-8E0F-3A9B7C5D1E2F","icon":"\u00e9"}`))
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != "host:6f1c1d4e-2b7a-5c39-8e0f-3a9b7c5d1e2f" || r.Label != "<b>&" {
		t.Fatalf("decoded %+v", r)
	}
	b, _ := json.Marshal(r)
	if string(b) != `{"label":"\u003cb\u003e\u0026","endpoints":["x"],"x_custom":{"a":1},"id":"host:6F1C1D4E-2B7A-5C39-8E0F-3A9B7C5D1E2F","icon":"\u00e9"}` {
		t.Fatalf("encoded %s", b)
	}
	if r, err := DecodeRecord(json.RawMessage(`{"id":"host:00000000-0000-0000-0000-000000000000"}`)); err != nil || r.ID != "" {
		t.Fatalf("nil UUID must read as no ID: %v %v", r, err)
	}
	for in, want := range map[string]string{
		``:                          "jsontext: unexpected EOF",
		`null`:                      "EOF",
		`"x"`:                       "json: cannot unmarshal JSON string into Go apitypes.HostRecord",
		`{"label":"a","label":"b"}`: `jsontext: duplicate object member name "label"`,
		`{"id":"bogus"}`:            `json: cannot unmarshal JSON string into Go apitypes.HostRecordID within "/id": host ID must start with "host:": "bogus"`,
		`{"id":"host:abc"}`:         `json: cannot unmarshal JSON string into Go apitypes.HostRecordID within "/id": invalid host ID UUID: invalid UUID length: 3`,
		`{"icon":5}`:                `json: cannot unmarshal JSON number into Go string within "/icon"`,
		`{"endpoints":"q"}`:         `json: cannot unmarshal JSON string into Go []string within "/endpoints"`,
		`{"updated_at":"x"}`:        `json: cannot unmarshal JSON string into Go time.Time within "/updated_at": parsing time "x" as "2006-01-02T15:04:05Z07:00": cannot parse "x" as "2006"`,
		`{"endpoints":["a",true]}`:  `json: cannot unmarshal JSON boolean into Go string within "/endpoints/1"`,
	} {
		if _, err := DecodeRecord(json.RawMessage(in)); err == nil || err.Error() != want {
			t.Errorf("%s: got %v, want %s", in, err, want)
		}
	}
}

func TestValidate(t *testing.T) {
	for in, want := range map[string]string{
		`{"label":"","endpoints":["x"]}`:              "host record label: is empty",
		`{"label":" a","endpoints":["x"]}`:            `host record label: " a" has leading or trailing space`,
		`{"label":"` + strings.Repeat("a", 65) + `"}`: "host record label: is longer than 64 characters",
		`{"label":"ok"}`:                              "host record endpoints: is empty, but a host needs at least one endpoint",
		`{"label":"ok","endpoints":["x","tcp://y"]}`:  `host record endpoints[1]: unsupported server endpoint scheme "tcp"`,
	} {
		r, err := DecodeRecord(json.RawMessage(in))
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Validate(); err == nil || err.Error() != want {
			t.Errorf("%s: got %v, want %s", in, err, want)
		}
	}
	r, _ := DecodeRecord(json.RawMessage(`{"label":"` + strings.Repeat("é", 64) + `","endpoints":["x"]}`))
	if err := r.Validate(); err != nil {
		t.Errorf("64 characters must fit: %v", err)
	}
}

func asText(r *Record) string {
	b, _ := json.Marshal(r)
	return string(b)
}

func record(t *testing.T, raw string) *Record {
	t.Helper()
	r, err := DecodeRecord(json.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestStore(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	path := filepath.Join(dir, "overlay", "hosts", "everywhere.json")
	view, err := s.List(nil)
	if err != nil || len(view.Hosts) != 0 {
		t.Fatalf("empty list: %v %v", view.Hosts, err)
	}
	if _, hash, _ := Listing(view.Hosts); hash != "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945" {
		t.Fatalf("empty hash %s", hash)
	}
	now := time.Date(2026, 12, 6, 6, 21, 11, 663432000, time.UTC)
	const id = "host:0199abcd-1234-7abc-8def-0123456789ab"
	// The server sets updated_at in place, drops source, and keeps the rest.
	stored, _, changed, err := s.Put(record(t, `{"updated_at":"2000-01-01T00:00:00Z","id":"`+id+`","label":"attic","endpoints":["a.example"],"source":"init.lua:3","x":null}`), nil, now)
	if err != nil || !changed {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(stored); string(b) != `{"updated_at":"2026-12-06T06:21:11.663432Z","id":"`+id+`","label":"attic","endpoints":["a.example"],"x":null}` {
		t.Fatalf("stored %s", b)
	}
	studio, view, _, err := s.Put(record(t, `{"label":"studio","endpoints":["s.example","b.example:9"]}`), nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(studio.ID, "host:") || len(view.Hosts) != 2 {
		t.Fatalf("generated %s", studio.ID)
	}
	if _, _, _, err := s.Put(record(t, `{"label":"STUDIO","endpoints":["q"]}`), nil, now); err == nil || err.Error() != `the label "studio" is already used by the host at s.example` || err.(*Error).Status != 409 {
		t.Fatalf("label conflict: %v", err)
	}
	// Putting the same host again changes nothing.
	again, _, changed, err := s.Put(record(t, `{"x":null,"label":"attic","id":"`+id+`","endpoints":["a.example"]}`), nil, now.Add(time.Hour))
	if a, b := asText(again), asText(view.Hosts[0]); err != nil || changed || a != b {
		t.Fatalf("unchanged put: %v %v", changed, err)
	}
	// A replacement keeps its place in the file.
	if _, _, _, err := s.Put(record(t, `{"id":"`+id+`","label":"Attic2","endpoints":["a.example"]}`), nil, now); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	lines := strings.Split(string(b), "\n")
	if len(lines) != 8 || lines[0] != "{" || lines[1] != `  "version": 1,` || !strings.Contains(lines[3], `"label":"Attic2"`) || !strings.Contains(lines[4], `"label":"studio"`) {
		t.Fatalf("file:\n%s", b)
	}
	if fi, _ := os.Stat(path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0600 { // Windows has no Unix modes
		t.Fatalf("file mode %v", fi.Mode())
	}
	view, _ = s.List(nil)
	sorted, hash, _ := Listing(view.Hosts)
	if !strings.HasPrefix(string(sorted), `[{"id":"`+id+`","label":"Attic2"`) {
		t.Fatalf("listing %s", sorted)
	}
	removed, view, err := s.Remove(id, nil)
	if err != nil || !removed || len(view.Hosts) != 1 {
		t.Fatalf("remove: %v %v", removed, err)
	}
	if removed, _, _ := s.Remove(id, nil); removed {
		t.Fatal("removed twice")
	}
	if _, after, _ := Listing(view.Hosts); after == hash {
		t.Fatal("hash did not change")
	}
	if _, view, err = s.Remove(studio.ID, nil); err != nil || len(view.Hosts) != 0 {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "{\n  \"version\": 1,\n  \"entries\": []\n}\n" {
		t.Fatalf("empty file %q", b)
	}
}

func TestStoreLimitsAndDamage(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	now := time.Now()
	pad := strings.Repeat("a", 600000)
	if _, _, _, err := s.Put(record(t, `{"label":"one","endpoints":["q"],"pad":"`+pad+`"}`), nil, now); err != nil {
		t.Fatal(err)
	}
	_, _, _, err := s.Put(record(t, `{"label":"two","endpoints":["q"],"pad":"`+pad+`"}`), nil, now)
	var coded *Error
	if !errors.As(err, &coded) || coded.Status != 413 || !strings.HasPrefix(err.Error(), "hosts/everywhere.json would be ") {
		t.Fatalf("oversize: %v", err)
	}
	path := filepath.Join(dir, "overlay", "hosts", "everywhere.json")
	for content, want := range map[string]string{
		"{bad":                       "hosts/everywhere.json is not a JSON object",
		`{"version":2,"entries":[]}`: "hosts/everywhere.json has version 2, but this Rex reads only version 1, so a newer Rex probably wrote it",
		`{"version":1,"entries":[{"label":"a"}]}`: "invalid stored host record: hosts/everywhere.json: entries[0] has no id",
	} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		for _, call := range []func() error{
			func() error { _, err := s.List(nil); return err },
			func() error {
				_, _, _, err := s.Put(record(t, `{"label":"x","endpoints":["q"]}`), nil, now)
				return err
			},
			func() error { _, _, err := s.Remove("host:0199abcd-1234-7abc-8def-0123456789ab", nil); return err },
		} {
			if err := call(); !errors.As(err, &coded) || coded.Status != 409 || err.Error() != want {
				t.Errorf("%s: got %v, want %s", content, err, want)
			}
		}
	}
}

func TestDeclaredHosts(t *testing.T) {
	if got := DeclaredID("Studio"); got != "host:2419b086-b186-5244-92c6-056bc79e2982" {
		t.Fatalf("declared ID %s", got)
	}
	declared := []Declared{
		{Label: "studio", Icon: "laptop", Endpoints: []string{"studio.example"}, Source: "init.lua:1"},
		{Label: "attic", Endpoints: []string{"attic.example"}, Source: "init.lua:2"},
		{Label: "Studio", Endpoints: []string{"dup"}, Source: "init.lua:3"},
		{Label: "bad ", Endpoints: []string{"x"}, Source: "init.lua:4"},
		{Label: "twin", ID: "host:0199abcd-1234-7abc-8def-0123456789ab", Endpoints: []string{"t1"}, Source: "init.lua:5"},
		{Label: "twin2", ID: "host:0199abcd-1234-7abc-8def-0123456789ab", Endpoints: []string{"t2"}, Source: "init.lua:6"},
		{Label: "garage", Endpoints: []string{"g2"}, Source: "init.lua:7"},
	}
	dir := t.TempDir()
	s := NewStore(dir)
	now := time.Date(2026, 12, 6, 8, 0, 0, 0, time.UTC)
	if _, _, _, err := s.Put(record(t, `{"label":"Garage","endpoints":["g.example"]}`), nil, now); err != nil {
		t.Fatal(err)
	}
	view, err := s.List(declared)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(view.Diagnostics)
	if want := `[{"severity":"warning","source":"init.lua:3","message":"the label \"studio\" is already used by the host at studio.example declared at init.lua:1"},` +
		`{"severity":"warning","source":"init.lua:4","message":"host \"bad \" is ignored: host record label: \"bad \" has leading or trailing space"},` +
		`{"severity":"warning","source":"init.lua:6","message":"\"host:0199abcd-1234-7abc-8def-0123456789ab\" is already set at init.lua:5, so this entry at init.lua:6 is ignored"},` +
		`{"severity":"warning","source":"init.lua:7","message":"the label \"Garage\" is already used by the host at g.example, which was stored through the API"}]`; string(b) != want {
		t.Fatalf("diagnostics:\n%s\nwant\n%s", b, want)
	}
	listing, _, _ := Listing(view.Hosts)
	if !strings.Contains(string(listing), `{"id":"host:2419b086-b186-5244-92c6-056bc79e2982","label":"studio","endpoints":["studio.example"],"icon":"laptop","source":"init.lua:1"}`) || strings.Count(string(listing), `"label"`) != 4 {
		t.Fatalf("listing %s", listing)
	}
	studio, attic := DeclaredID("studio"), DeclaredID("attic")
	if _, _, _, err := s.Put(record(t, `{"label":"STUDIO","endpoints":["q"]}`), declared, now); err == nil || err.Error() != `the label "studio" is already used by the host at studio.example declared at init.lua:1` {
		t.Fatalf("clash with a declared host: %v", err)
	}
	// A put with a declared host's ID stores a host in its place.
	stored, view, _, err := s.Put(record(t, `{"id":"`+studio+`","label":"studio","endpoints":["new.example"],"source":"init.lua:1"}`), declared, now)
	if err != nil || source(stored) != "" || !strings.Contains(asText(stored), "updated_at") {
		t.Fatalf("replace: %s %v", asText(stored), err)
	}
	// Removing a declared host hides it; removing the stored host that took
	// a declared host's place removes both.
	if removed, _, err := s.Remove(attic, declared); err != nil || !removed {
		t.Fatalf("remove declared: %v %v", removed, err)
	}
	if removed, _, _ := s.Remove(attic, declared); removed {
		t.Fatal("removed a hidden host again")
	}
	removed, view, err := s.Remove(studio, declared)
	if err != nil || !removed || view.shown(studio) {
		t.Fatalf("remove replacement: %v %v", removed, err)
	}
	path := filepath.Join(dir, "overlay", "hosts", "everywhere.json")
	b, _ = os.ReadFile(path)
	if !strings.HasSuffix(string(b), "  ],\n  \"removals\": [\n    {\"id\":\""+attic+"\"},\n    {\"id\":\""+studio+"\"}\n  ]\n}\n") {
		t.Fatalf("file:\n%s", b)
	}
	// A put brings a removed host back, as a stored host.
	if _, view, _, err = s.Put(record(t, `{"id":"`+attic+`","label":"attic","endpoints":["attic.example"]}`), declared, now); err != nil {
		t.Fatal(err)
	}
	if b, _ = os.ReadFile(path); strings.Contains(string(b), attic+`"}`) {
		t.Fatalf("removal kept after put:\n%s", b)
	}
	listing, _, _ = Listing(view.Hosts)
	if strings.Contains(string(listing), "init.lua:2") || !strings.Contains(string(listing), `"label":"attic"`) {
		t.Fatalf("listing after put %s", listing)
	}
}
