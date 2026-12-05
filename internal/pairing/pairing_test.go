package pairing

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lockwo/openrex/internal/pairing/tunnel"
	"github.com/lockwo/openrex/internal/privatefs"
	"github.com/lockwo/openrex/internal/testtemp"
	"github.com/tailscale/tailcat"
	"tailscale.com/types/key"
)

// fakeNode stands in for the tunnel: each device dial is a pipe whose
// server end the controller accepts, as the tunnel hands it a device's
// connection.
type fakeNode struct {
	allow    func(key.NodePublic) bool
	conns    chan net.Conn
	done     chan struct{}
	startErr error

	mu      sync.Mutex
	dropped []key.NodePublic
	closed  bool
}

func (n *fakeNode) Start(context.Context) error { return n.startErr }
func (n *fakeNode) Address() tunnel.Address {
	priv := key.NewNode()
	return tunnel.Address{Server: priv.Public(), Disco: tailcat.DiscoPublicForNode(priv).DiscoPublic, PresharedKey: tailcat.NewPresharedKey(), Relays: []int{901, 902}}
}
func (n *fakeNode) Listener() net.Listener { return fakeListener{n} }
func (n *fakeNode) DisconnectDevice(k key.NodePublic) {
	n.mu.Lock()
	n.dropped = append(n.dropped, k)
	n.mu.Unlock()
}
func (n *fakeNode) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.closed {
		n.closed = true
		close(n.done)
	}
	return nil
}

func (n *fakeNode) wasDropped(k key.NodePublic) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, d := range n.dropped {
		if d == k {
			return true
		}
	}
	return false
}

type fakeListener struct{ n *fakeNode }

func (l fakeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.n.conns:
		return c, nil
	case <-l.n.done:
		return nil, net.ErrClosed
	}
}
func (fakeListener) Close() error   { return nil }
func (fakeListener) Addr() net.Addr { return &net.UnixAddr{Name: "pairing", Net: "pairing"} }

type harness struct {
	t     *testing.T
	c     *Controller
	nodes []*fakeNode
}

func newHarness(t *testing.T, dir string) *harness {
	h := &harness{t: t}
	h.c = New(dir, nil, Options{UserAgent: "openrex/test", Browser: true})
	h.c.hostname = func() (string, error) { return "studio", nil }
	h.c.newNode = func(allow func(key.NodePublic) bool) node {
		n := &fakeNode{allow: allow, conns: make(chan net.Conn), done: make(chan struct{})}
		h.nodes = append(h.nodes, n)
		return n
	}
	h.c.UseAPI(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d, _ := DeviceFrom(r.Context())
		_, _ = io.WriteString(w, "api for "+d.Display())
	}))
	t.Cleanup(h.c.Shutdown)
	return h
}

func (h *harness) node() *fakeNode { return h.nodes[len(h.nodes)-1] }

// device is a device with node key k, reaching the tunnel when it lets it.
type device struct {
	h *harness
	k key.NodePublic
}

func (h *harness) device() device { return device{h, key.NewNode().Public()} }

func (d device) client() *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		n := d.h.node()
		if !n.allow(d.k) {
			return nil, errors.New("the tunnel ignores this device")
		}
		client, server := net.Pipe()
		select {
		case n.conns <- &tunnel.Conn{Conn: server, Device: d.k}:
			return client, nil
		case <-n.done:
			return nil, net.ErrClosed
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}}
}

func (d device) do(method, path, body string) (int, string, error) {
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, "http://rex"+path, r)
	res, err := d.client().Do(req)
	if err != nil {
		return 0, "", err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, strings.TrimSpace(string(b)), nil
}

func (d device) exchange(method, body string) (int, string) {
	d.h.t.Helper()
	code, reply, err := d.do(method, Path, body)
	if err != nil {
		d.h.t.Fatalf("%s %s: %v", method, Path, err)
	}
	return code, reply
}

func (h *harness) open(name string) Link {
	h.t.Helper()
	raw, st, err := h.c.Open(context.Background(), name)
	if err != nil || st.State != "on" || st.OpenUntil == "" {
		h.t.Fatalf("open: %+v %v", st, err)
	}
	l, err := ParseLink(raw)
	if err != nil {
		h.t.Fatalf("parse %q: %v", raw, err)
	}
	return l
}

func ask(token, name string) string {
	b, _ := json.Marshal(map[string]string{"token": token, "name": name})
	return string(b)
}

func TestParseDeviceID(t *testing.T) {
	hexID := strings.Repeat("7A", 32)
	for in, want := range map[string]string{
		"":                             "device_id is required",
		"nodekey:abc":                  "device_id is not a device ID",
		" nodekey:" + hexID:            "device_id is not a device ID",
		"NODEKEY:" + hexID:             "device_id is not a device ID",
		hexID:                          "device_id is not a device ID",
		"nodekey:" + hexID[:62] + "g0": "device_id is not a device ID",
	} {
		var e *Error
		if _, err := ParseDeviceID(in); !errors.As(err, &e) || e.Code != 400 || !strings.HasPrefix(e.Msg, want) {
			t.Errorf("%q: %v, want 400 %q", in, err, want)
		}
	}
	if k, err := ParseDeviceID("nodekey:" + hexID); err != nil || k.String() != "nodekey:"+strings.ToLower(hexID) {
		t.Errorf("upper-case hex: %v %v", k, err)
	}
}

func TestCleanName(t *testing.T) {
	for in, want := range map[string]string{
		"Studio\a Mac": "Studio Mac",
		"a\tb":         "a b",
		"a\r\n\t b":    "a b",
		"a\x00b":       "ab",
		"a\u0085b":     "a b",
		"  lead":       "lead",
		"trail  ":      "trail",
		"\t":           "",
		"\u200bzero":   "\u200bzero",
		"Bob\a Phone\t" + strings.Repeat("0", 70): "Bob Phone " + strings.Repeat("0", 54),
	} {
		if got := CleanName(in); got != want {
			t.Errorf("CleanName(%q) = %q, want %q", in, got, want)
		}
	}
	if got := CleanName(strings.Repeat("é", 40)); got != strings.Repeat("é", 32) {
		t.Errorf("a long name must be cut to 64 bytes on a character boundary: %q", got)
	}
}

// Rex's link: the address of the reference server's tunnel, a name and a
// token.
const rexLink = "rex://pair?a=rxAQEg-l1UeC48Uk1vUCZyXfaRzDc__sUZ1eBbLQdQFWVu2X0CIJxtCxNLwVhVIkFnM3GWMLYbe-R2LNaJOI5C3uyimhNcAyA5KGetTAIPdTO9ipGrbgtGTnb-FijZkIy56DTS9jZ-XQQEA4UDhg&n=Jack%27s%20Studio&t=69iU8fKF9HHncV2NibqcuA"

func TestLink(t *testing.T) {
	l, err := ParseLink(rexLink)
	if err != nil {
		t.Fatal(err)
	}
	if l.Name != "Jack's Studio" || l.Token != "69iU8fKF9HHncV2NibqcuA" || len(l.Address.Relays) != 2 || l.Address.Relays[0] != 901 || l.Address.Relays[1] != 902 {
		t.Errorf("parsed %+v", l)
	}
	if got := l.String(); got != rexLink {
		t.Errorf("formatted\n%s\nwant\n%s", got, rexLink)
	}
	l.Name = ""
	if got := l.String(); strings.Contains(got, "&n=") {
		t.Errorf("a link without a name has no n: %s", got)
	}
	for _, bad := range []string{"https://pair?a=rx&t=1", "rex://pair?a=http%3A%2F%2Fexample.com&t=1", strings.Replace(rexLink, "&t=69iU8fKF9HHncV2NibqcuA", "", 1)} {
		if _, err := ParseLink(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestPairAllowAndRemove(t *testing.T) {
	dir := filepath.Join(testtemp.Dir(t), "pairing")
	h := newHarness(t, dir)
	if st := h.c.Status(); st.State != "off" {
		t.Errorf("before a window: %+v", st)
	}
	l := h.open("Studio\a Mac")
	if l.Name != "Studio Mac" {
		t.Errorf("name %q", l.Name)
	}
	a, b := h.device(), h.device()

	for _, tt := range []struct {
		method, body string
		code         int
		want         string
	}{
		{"GET", "", 200, `{"state":"none"}`},
		{"DELETE", "", 200, `{"state":"none"}`},
		{"PUT", "", 405, `{"reason":"bad_request","error":"use GET, POST, or DELETE"}`},
		{"POST", "", 400, `{"reason":"bad_request","error":"the request to pair is not valid"}`},
		{"POST", "[]", 400, `{"reason":"bad_request","error":"the request to pair is not valid"}`},
		{"POST", `{"token":5}`, 400, `{"reason":"bad_request","error":"the request to pair is not valid"}`},
		{"POST", ask(l.Token, "x") + " x", 400, `{"reason":"bad_request","error":"the request to pair is not valid"}`},
		{"POST", `{"token":"` + l.Token + `","pad":"` + strings.Repeat("a", 4096) + `"}`, 400, `{"reason":"bad_request","error":"the request to pair is not valid"}`},
		{"POST", `{"token":"wrong"}`, 403, `{"reason":"not_pairing","error":"this pairing link has stopped working"}`},
	} {
		if code, reply := a.exchange(tt.method, tt.body); code != tt.code || reply != tt.want {
			t.Errorf("%s %.40q: %d %s, want %d %s", tt.method, tt.body, code, reply, tt.code, tt.want)
		}
	}
	// An unpaired device reaches nothing but the exchange.
	if _, _, err := a.do("GET", "/api/control", ""); err == nil {
		t.Error("an unpaired device reached the API")
	}

	code, reply := a.exchange("POST", " "+ask(l.Token, "Phone\tA"))
	var first reply2
	if json.Unmarshal([]byte(reply), &first) != nil || code != 200 || first.State != "waiting" || len(first.Code) != 6 {
		t.Fatalf("ask: %d %s", code, reply)
	}
	st := h.c.Status()
	if st.Request == nil || st.Request.Code != first.Code || st.Request.Name != "Phone A" || st.Request.DeviceID != a.k.String() {
		t.Errorf("owner sees %+v", st.Request)
	}
	if code, reply := b.exchange("POST", ask(l.Token, "b")); code != 409 || reply != `{"reason":"busy","error":"another device is waiting for the owner's answer"}` {
		t.Errorf("second device: %d %s", code, reply)
	}
	if _, reply := a.exchange("POST", ask(l.Token, "again")); reply != `{"state":"waiting","code":"`+first.Code+`"}` {
		t.Errorf("asking again: %s", reply)
	}

	answer := make(chan string, 1)
	go func() { _, reply := a.exchange("GET", ""); answer <- reply }()
	time.Sleep(50 * time.Millisecond)
	if _, err := h.c.Confirm(a.k.String()); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-answer:
		if got != `{"state":"allowed"}` {
			t.Errorf("poll answered %s", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the poll did not see the owner's answer")
	}
	if st := h.c.Status(); st.State != "on" || st.OpenUntil != "" || len(st.Devices) != 1 || st.Devices[0].Name != "Phone A" {
		t.Errorf("after confirm: %+v", st)
	}
	if code, reply, err := a.do("GET", "/api/anything", ""); err != nil || code != 200 || reply != "api for Phone A" {
		t.Errorf("paired device: %d %q %v", code, reply, err)
	}
	if code, reply := a.exchange("POST", ask(l.Token, "late")); code != 403 || !strings.Contains(reply, "not_pairing") {
		t.Errorf("the used link: %d %s", code, reply)
	}

	// The list survives a restart, in Rex's format.
	raw, err := os.ReadFile(filepath.Join(dir, listFile))
	if err != nil {
		t.Fatal(err)
	}
	var file map[string][]map[string]string
	if json.Unmarshal(raw, &file) != nil || len(file["devices"]) != 1 || file["devices"][0]["key"] != a.k.String() || file["devices"][0]["name"] != "Phone A" {
		t.Errorf("device list %s", raw)
	}
	h.c.Shutdown()
	h2 := newHarness(t, dir)
	h2.c.Resume()
	deadline := time.Now().Add(5 * time.Second)
	for h2.c.Status().State != "on" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	a.h = h2
	if code, reply, err := a.do("GET", "/api/x", ""); err != nil || code != 200 || reply != "api for Phone A" {
		t.Errorf("after restart: %d %q %v", code, reply, err)
	}

	// As on Rex, the reply still shows the tunnel up; it goes offline next,
	// with no device left and no window open.
	st, err = h2.c.Remove(a.k.String())
	if err != nil || st.State != "on" || len(st.Devices) != 0 {
		t.Errorf("remove: %+v %v", st, err)
	}
	if st := h2.c.Status(); st.State != "off" {
		t.Errorf("after remove: %+v", st)
	}
	if !h2.nodes[0].wasDropped(a.k) {
		t.Error("a removed device must be put out of the tunnel")
	}
}

type reply2 struct{ State, Code string }

func TestRefuseWithdrawAndClose(t *testing.T) {
	h := newHarness(t, filepath.Join(testtemp.Dir(t), "pairing"))
	l := h.open("")
	if l.Name != "studio" {
		t.Errorf("default name %q", l.Name)
	}
	a, b, c := h.device(), h.device(), h.device()
	a.exchange("POST", ask(l.Token, "a"))
	if _, err := h.c.Reject(a.k.String()); err != nil {
		t.Fatal(err)
	}
	// As on Rex, the window lets a device it turned away in no more.
	if _, _, err := a.do("GET", Path, ""); err == nil {
		t.Error("a refused device came through the tunnel again")
	}
	b.exchange("POST", ask(l.Token, "b"))
	if _, reply := b.exchange("DELETE", ""); reply != `{"state":"none"}` {
		t.Errorf("withdraw: %s", reply)
	}
	if st := h.c.Status(); st.Request != nil {
		t.Errorf("a withdrawn device still waits: %+v", st.Request)
	}
	c.exchange("POST", ask(l.Token, "c"))
	st := h.c.Close()
	if st.State != "on" || st.OpenUntil != "" || st.Request != nil {
		t.Errorf("after close: %+v", st)
	}
	for _, d := range []device{a, b, c} {
		if !h.nodes[0].wasDropped(d.k) {
			t.Errorf("an unpaired device stayed in the tunnel after the window closed")
		}
	}
}

func TestDefaultName(t *testing.T) {
	h := newHarness(t, filepath.Join(testtemp.Dir(t), "pairing"))
	h.c.hostname = func() (string, error) { return "studio-mac.local", nil }
	if l := h.open(""); l.Name != "studio-mac" {
		t.Errorf("default name %q, Rex keeps the host name up to its first dot", l.Name)
	}
	if l := h.open("Studio.Mac"); l.Name != "Studio.Mac" {
		t.Errorf("a given name became %q", l.Name)
	}
}

func TestAbandon(t *testing.T) {
	if testing.Short() {
		t.Skip("waits out the abandon timer")
	}
	h := newHarness(t, filepath.Join(testtemp.Dir(t), "pairing"))
	l := h.open("x")
	a := h.device()
	a.exchange("POST", ask(l.Token, "a"))
	time.Sleep(abandonAfter + time.Second)
	if st := h.c.Status(); st.Request != nil {
		t.Errorf("a device that stopped asking still waits: %+v", st.Request)
	}
}

func TestStartFails(t *testing.T) {
	h := newHarness(t, filepath.Join(testtemp.Dir(t), "pairing"))
	h.c.newNode = func(func(key.NodePublic) bool) node {
		return &fakeNode{startErr: errors.New("reading the relay list: offline"), done: make(chan struct{})}
	}
	_, _, err := h.c.Open(context.Background(), "x")
	var e *Error
	if !errors.As(err, &e) || e.Code != 409 || e.Msg != "pairing: starting the tunnel: reading the relay list: offline" {
		t.Errorf("open: %v", err)
	}
	if st := h.c.Status(); st.State != "off" || st.Error != e.Msg {
		t.Errorf("status %+v", st)
	}
}

func TestUnreadableDeviceList(t *testing.T) {
	dir := filepath.Join(testtemp.Dir(t), "pairing")
	// Write it as the server would: Windows refuses a file that only has
	// Unix permission bits set, before the content is even read.
	if err := privatefs.EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	f, err := privatefs.CreateTemp(dir, ".devices-*.tmp")
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString(`{"devices":[{"key":"bogus"}]}`)
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(f.Name(), filepath.Join(dir, listFile))
	}
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, dir)
	if st := h.c.Status(); st.State != "off" || !strings.Contains(st.Error, "is not valid") {
		t.Errorf("status %+v", st)
	}
	if _, _, err := h.c.Open(context.Background(), ""); err == nil || err.(*Error).Code != 409 {
		t.Errorf("open: %v", err)
	}
	if _, err := h.c.Remove("nodekey:" + strings.Repeat("0", 64)); err == nil || err.(*Error).Code != 409 {
		t.Errorf("remove: %v", err)
	}
}

// A paired browser's request, a WebSocket's included, ends as soon as the
// owner removes the device.
func TestBrowserDeviceRemovalEndsRequests(t *testing.T) {
	h := newHarness(t, filepath.Join(testtemp.Dir(t), "pairing"))
	l := h.open("")
	bearer := NewBrowserKey()
	k, _ := BrowserDevice(bearer)
	pair := httptest.NewRequest("POST", BrowserPath, strings.NewReader(ask(l.Token, "Browser")))
	pair.Header.Set("Authorization", "Bearer "+bearer)
	answered := make(chan string, 1)
	go func() {
		w := httptest.NewRecorder()
		h.c.ServeBrowserExchange(w, pair)
		answered <- w.Body.String()
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := h.c.Confirm(k.String()); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := <-answered; !strings.Contains(got, `"state":"paired"`) {
		t.Fatalf("exchange: %s", got)
	}
	ended := make(chan bool, 1)
	held := make(chan struct{})
	req := httptest.NewRequest("GET", "/api/control", nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	go func() {
		ended <- h.c.ServeDevice(httptest.NewRecorder(), req, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(held)
			<-r.Context().Done()
		}))
	}()
	<-held
	if _, err := h.c.Remove(k.String()); err != nil {
		t.Fatal(err)
	}
	select {
	case served := <-ended:
		if !served {
			t.Fatal("the paired browser was not served")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the removed device's request kept running")
	}
	if h.c.ServeDevice(httptest.NewRecorder(), req, http.NotFoundHandler()) {
		t.Fatal("a removed browser was served")
	}
}
