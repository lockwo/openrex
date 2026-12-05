package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type apiClient struct {
	base string
	http *http.Client
}

func clientFor(h *httptest.Server) apiClient {
	return apiClient{h.URL, &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second}}
}
func (a apiClient) call(t *testing.T, method, path string, in any, code int, out any) {
	t.Helper()
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(raw)
	}
	r, err := http.NewRequest(method, a.base+"/api/"+path, body)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	resp, err := a.http.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != code {
		msg, _ := io.ReadAll(resp.Body)
		t.Fatalf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, msg)
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatal(err)
		}
	}
}

// keepOpen and rexKeepOpen keep a block whose program exits, as --keep-open
// does, for tests that inspect it afterwards.
var (
	keepOpen    = &exitOptions{OnCompletion: new(false)}
	rexKeepOpen = map[string]any{"on_completion": false}
)

func shellScript(unix, win string) []string {
	if runtime.GOOS == "windows" {
		return []string{defaultShell(), "/d", "/q", "/v:on", "/c", win}
	}
	return []string{"/bin/sh", "-c", unix}
}
func line(s string) []byte {
	if runtime.GOOS == "windows" {
		return []byte(s + "\r")
	}
	return []byte(s + "\n")
}

// Accumulate normal HTTP responses, including short reads. No timing sleeps:
// the server wakes the request on new bytes or terminal completion.
func (a apiClient) readUntil(t *testing.T, id string, offset int64, marker string, exit bool) ([]byte, int64, *int) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	var buf bytes.Buffer
	for time.Now().Before(deadline) {
		var o output
		a.call(t, "GET", fmt.Sprintf("blocks/%s/output?offset=%d&wait=1", id, offset), nil, 200, &o)
		if o.Start != offset || o.Next != offset+int64(len(o.Data)) {
			t.Fatalf("noncontiguous output at %d: %d..%d", offset, o.Start, o.Next)
		}
		offset = o.Next
		buf.Write(o.Data)
		if strings.Contains(buf.String(), marker) && (!exit || o.ExitCode != nil) {
			return buf.Bytes(), offset, o.ExitCode
		}
		if o.ExitCode != nil {
			break
		}
	}
	t.Fatalf("did not receive %q (exit=%v): %q", marker, exit, buf.Bytes())
	return nil, offset, nil
}

func TestDetachedShellInputReplayAndExit(t *testing.T) {
	s := New()
	t.Cleanup(func() { s.Close() })
	h := httptest.NewServer(s)
	t.Cleanup(h.Close)
	a := clientFor(h)
	var id ids
	argv := shellScript(`printf 'boot:%s\n' "$REX_BLOCK"; IFS= read -r a; printf 'first:%s\n' "$a"; IFS= read -r b; printf 'last:%s\n' "$b"; exit 37`, `echo boot:!REX_BLOCK!&set /p a=&echo first:!a!&set /p b=&echo last:!b!&exit /b 37`)
	a.call(t, "POST", "sessions", launch{Label: "test", Argv: argv, Exit: keepOpen}, 201, &id)
	path := "blocks/" + id.Block
	prefix, offset, _ := a.readUntil(t, id.Block, 0, "boot:"+id.Block, false)
	a.call(t, "POST", path+"/resize", map[string]int{"cols": 117, "rows": 43}, 204, nil)
	a.call(t, "POST", path+"/input", map[string][]byte{"data": line("left")}, 204, nil)
	first, afterFirst, _ := a.readUntil(t, id.Block, offset, "first:left", false)
	// Use a different HTTP client. No connection owns or holds open the PTY.
	a = clientFor(h)
	a.call(t, "POST", path+"/input", map[string][]byte{"data": line("right")}, 204, nil)
	last, end, code := a.readUntil(t, id.Block, afterFirst, "last:right", true)
	if *code != 37 {
		t.Fatalf("exit=%d", *code)
	}
	all, replayEnd, code := a.readUntil(t, id.Block, 0, "last:right", true)
	if !bytes.Equal(all, bytes.Join([][]byte{prefix, first, last}, nil)) || replayEnd != end || *code != 37 {
		t.Fatalf("replay mismatch: %q", all)
	}
	var v listView
	a.call(t, "GET", "sessions", nil, 200, &v)
	b := v.Sessions[0].Windows[0].Blocks[0]
	if b.ExitCode == nil || *b.ExitCode != 37 || b.Cols != 117 || b.Rows != 43 {
		t.Fatalf("wrong block metadata: %+v", b)
	}
	a.call(t, "DELETE", path, nil, 204, nil)
	a.call(t, "GET", path+"/output", nil, 404, nil)
}

func TestFastExitRetainsTailAndStatus(t *testing.T) {
	s := New()
	defer s.Close()
	h := httptest.NewServer(s)
	defer h.Close()
	a := clientFor(h)
	argv := shellScript(`printf '\033]2;build window\007\033]7501;state=done:id=run\007final line'; exit 19`, `echo final line&exit /b 19`)
	var id ids
	a.call(t, "POST", "sessions", launch{Argv: argv, Exit: keepOpen}, 201, &id)
	_, _, code := a.readUntil(t, id.Block, 0, "final line", true)
	if *code != 19 {
		t.Fatalf("fast exit=%d", *code)
	}
	if runtime.GOOS != "windows" {
		var v listView
		a.call(t, "GET", "sessions", nil, 200, &v)
		b := v.Sessions[0].Windows[0].Blocks[0]
		if b.Title != "build window" || b.ProgramStatus == nil || b.ProgramStatus.State != "done" {
			t.Fatalf("OSC metadata lost: %+v", b)
		}
	}
}

func TestReplayEvictionAndPagination(t *testing.T) {
	raw := make([]byte, 2*historyLimit+829)
	for i := range raw {
		raw[i] = byte((i/311 + i) % 251)
	}
	var h history
	for remaining := raw; len(remaining) > 0; {
		n := min(len(remaining), 15379)
		h.append(remaining[:n])
		remaining = remaining[n:]
	}
	offset := int64(0)
	expected := int64(len(raw) - historyLimit)
	code := 7
	for {
		o := h.read(offset, &code)
		if o.Start != expected || o.Next <= o.Start || !bytes.Equal(o.Data, raw[o.Start:o.Next]) {
			t.Fatalf("incorrect retained interval: %d..%d, wanted start %d", o.Start, o.Next, expected)
		}
		if o.Next == int64(len(raw)) {
			if o.ExitCode == nil || *o.ExitCode != 7 {
				t.Fatal("missing terminal exit")
			}
			break
		}
		if o.ExitCode != nil {
			t.Fatal("early exit indication would truncate replay")
		}
		offset, expected = o.Next, o.Next
	}
	o := h.read(1<<50, &code)
	if o.Start != h.end || o.Next != h.end || len(o.Data) != 0 {
		t.Fatalf("future offset not clamped: %+v", o)
	}
}

func TestRestoreKeepsSplitAnchorsWithoutRerunningCommands(t *testing.T) {
	state, cwd := t.TempDir(), t.TempDir()
	s, err := Open(state)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := httptest.NewServer(s)
	defer h.Close()
	a := clientFor(h)
	var root, right, below ids
	argv := shellScript(`printf x >> started; printf SECRET_MARKER`, `echo x>>started&echo SECRET_MARKER`)
	a.call(t, "POST", "sessions", launch{Label: "work", CWD: cwd, Argv: argv, Exit: keepOpen}, 201, &root)
	a.readUntil(t, root.Block, 0, "SECRET_MARKER", true)
	a.call(t, "POST", "splits", launch{BlockID: root.Block, Direction: "right", Label: "right"}, 201, &right)
	// As in Rex, a split starts in the directory it names, not its anchor's.
	a.call(t, "POST", "splits", launch{BlockID: root.Block, Direction: "below", Label: "below", CWD: cwd}, 201, &below)
	var before listView
	a.call(t, "GET", "sessions", nil, 200, &before)
	_ = s.Close()
	raw, err := os.ReadFile(filepath.Join(state, "layout.json"))
	if err != nil || bytes.Contains(raw, []byte("SECRET_MARKER")) {
		t.Fatalf("unsafe snapshot: %v %s", err, raw)
	}
	counter := filepath.Join(cwd, "started")
	original, err := os.ReadFile(counter)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := Open(state)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	h2 := httptest.NewServer(s2)
	defer h2.Close()
	a = clientFor(h2)
	var v listView
	a.call(t, "GET", "sessions", nil, 200, &v)
	se := v.Sessions[0]
	w := se.Windows[0]
	p := w.Layout
	// A pane restores where its process was, as the system names it.
	realCWD, _ := filepath.EvalSymlinks(cwd)
	if se.ID != root.Session || se.Label != "work" || w.ID != root.Window || len(w.Blocks) != 3 || w.Blocks[0].ID != root.Block || w.Blocks[1].ID != below.Block || w.Blocks[2].ID != right.Block || w.Blocks[1].Label != "below" || w.Blocks[1].CWD != cwd && w.Blocks[1].CWD != realCWD || w.Blocks[0].StreamID == before.Sessions[0].Windows[0].Blocks[0].StreamID {
		t.Fatalf("layout/stream identity not restored: %+v", w)
	}
	if p == nil || p.Direction != "right" || p.First == nil || p.First.Direction != "below" || p.First.First.BlockID != root.Block || p.First.Second.BlockID != below.Block || p.Second.BlockID != right.Block {
		t.Fatalf("restored split geometry: %+v", p)
	}
	// An input round-trip proves the restored process is a fresh shell.
	command := "printf 'ready:%s\\n' \"$REX_BLOCK\""
	if runtime.GOOS == "windows" {
		command = "echo ready:%REX_BLOCK%"
	}
	a.call(t, "POST", "blocks/"+root.Block+"/input", map[string][]byte{"data": line(command)}, 204, nil)
	a.readUntil(t, root.Block, 0, "ready:"+root.Block, false)
	current, err := os.ReadFile(counter)
	if err != nil || !bytes.Equal(current, original) {
		t.Fatalf("saved command was replayed: %q -> %q (%v)", original, current, err)
	}
	a.call(t, "DELETE", "blocks/"+root.Block, nil, 204, nil)
	a.call(t, "GET", "sessions", nil, 200, &v)
	p = v.Sessions[0].Windows[0].Layout
	if p.First.BlockID != below.Block || p.Second.BlockID != right.Block {
		t.Fatal("deletion changed surviving split orientation")
	}
}
