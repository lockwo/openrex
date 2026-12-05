package tailnet

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/views"
)

// fakeNode stands in for a tsnet node, so the lifecycle runs without a
// network.
type fakeNode struct {
	mu        sync.Mutex
	cfg       Config
	status    ipnstate.Status
	members   bool
	logins    int
	logouts   int
	loginErr  error
	logoutErr error
	hostname  string
	closed    bool
	serve     chan error
	ready     chan string
	changes   chan struct{}
}

func (f *fakeNode) Status(context.Context) (*ipnstate.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.status
	return &st, nil
}
func (f *fakeNode) StartLogin(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logins++
	return f.loginErr
}
func (f *fakeNode) Logout(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logouts++
	return f.logoutErr
}
func (f *fakeNode) SetHostname(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hostname = name
	return nil
}
func (f *fakeNode) SetAllowMembers(m bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.members = m
}
func (f *fakeNode) Watch(ctx context.Context, changed func()) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-f.changes:
			changed()
		}
	}
}
func (f *fakeNode) Serve(ctx context.Context, _ http.Handler, ready func(string)) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-f.serve:
			return err
		case url := <-f.ready:
			ready(url)
		}
	}
}
func (f *fakeNode) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}
func (f *fakeNode) set(change func(*ipnstate.Status)) {
	f.mu.Lock()
	change(&f.status)
	f.mu.Unlock()
	f.changes <- struct{}{}
}

type fixture struct {
	*Controller
	nodes  []*fakeNode
	events chan Status
}

func newFixture(t *testing.T, hostname, control string) *fixture {
	t.Helper()
	f := &fixture{events: make(chan Status, 64)}
	f.Controller = NewController(filepath.Join(t.TempDir(), "tsnet"), hostname, control, http.NotFoundHandler(), nil)
	f.start = func(cfg Config) (backend, error) {
		if err := cfg.validate(); err != nil {
			return nil, err
		}
		n := &fakeNode{cfg: cfg, status: ipnstate.Status{BackendState: "NoState"}, members: cfg.AllowMembers, hostname: cfg.Hostname, serve: make(chan error), ready: make(chan string), changes: make(chan struct{})}
		f.nodes = append(f.nodes, n)
		return n, nil
	}
	f.OnChange = func(st Status) { f.events <- st }
	t.Cleanup(func() { f.Close() })
	return f
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func statusCode(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

// waitFor returns the first reported status that satisfies ok.
func (f *fixture) waitFor(t *testing.T, ok func(Status) bool) Status {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case st := <-f.events:
			if ok(st) {
				return st
			}
		case <-timeout:
			t.Fatal("status never reached the expected state")
		}
	}
}

func TestDisabledTailscale(t *testing.T) {
	f := newFixture(t, "", "")
	ctx := t.Context()
	if got := asJSON(t, f.Status(ctx)); got != `{"state":"disabled","allow_tailnet_members":false}` {
		t.Fatalf("status: %s", got)
	}
	if got := asJSON(t, f.Disable(ctx)); got != `{"state":"disabled","allow_tailnet_members":false}` {
		t.Fatalf("disable: %s", got)
	}
	if st, err := f.Logout(ctx); err != nil || st.State != "disabled" {
		t.Fatalf("logout while off: %v %v", st, err)
	}
	if _, err := f.Login(ctx); statusCode(err) != 409 || err.Error() != "enable Tailscale before requesting a sign-in link" {
		t.Fatalf("login while off: %v", err)
	}
	// Being off is reported before the name is checked.
	if _, err := f.Rename(ctx, "-bad"); statusCode(err) != 409 || err.Error() != "enable Tailscale before renaming it, or pass the hostname when enabling it" {
		t.Fatalf("rename while off: %v", err)
	}
	if len(f.nodes) != 0 {
		t.Fatal("a call other than enable started a node")
	}
}

func TestEnableValidation(t *testing.T) {
	f := newFixture(t, "", "")
	ctx := t.Context()
	for _, tc := range []struct {
		req  EnableRequest
		want string
	}{
		{EnableRequest{Tags: []string{"tag:rex"}}, "tailscale: advertising tags gives this node a machine identity with no owner, so owner-only access would admit nobody. Pass --tailscale-allow-tailnet-members (allow_tailnet_members in the API) or drop the tags."},
		{EnableRequest{Tags: []string{"rex"}, AllowMembers: true}, `invalid tailscale advertise tag "rex": tags must start with 'tag:'`},
		{EnableRequest{ControlURL: "ftp://x"}, `invalid tailscale control URL "ftp://x": scheme must be http or https`},
		{EnableRequest{ControlURL: "https://"}, `invalid tailscale control URL "https://": missing host`},
		{EnableRequest{ControlURL: "https://u@h"}, `invalid tailscale control URL "https://u@h": must not contain credentials, a query, or a fragment`},
	} {
		if _, err := f.Enable(ctx, tc.req); statusCode(err) != 400 || err.Error() != tc.want {
			t.Errorf("enable %+v: %v", tc.req, err)
		}
	}
	if len(f.nodes) != 0 || f.Status(ctx).State != "disabled" {
		t.Fatal("a rejected enable started a node")
	}
}

func TestEnableLifecycle(t *testing.T) {
	f := newFixture(t, "", "")
	ctx := t.Context()
	st, err := f.Enable(ctx, EnableRequest{AuthKey: "fixture-only"})
	if err != nil {
		t.Fatal(err)
	}
	if got := asJSON(t, st); got != `{"state":"starting","allow_tailnet_members":false,"https":{"state":"pending"}}` {
		t.Fatalf("enable: %s", got)
	}
	n := f.nodes[0]
	if n.cfg.Hostname != DefaultHostname || n.cfg.AuthKey != "fixture-only" || filepath.Base(n.cfg.Dir) != "node" {
		t.Fatalf("started with %+v", n.cfg)
	}
	n.set(func(s *ipnstate.Status) {
		s.BackendState = "NeedsLogin"
		s.AuthURL = "https://login.example.invalid/a/fixture"
	})
	st = f.waitFor(t, func(s Status) bool { return s.State == "needs_login" })
	if got := asJSON(t, st); got != `{"state":"needs_login","auth_url":"https://login.example.invalid/a/fixture","allow_tailnet_members":false,"https":{"state":"pending"}}` {
		t.Fatalf("needs login: %s", got)
	}
	// A second enable applies only the admission policy.
	if st, err = f.Enable(ctx, EnableRequest{AllowMembers: true, Hostname: "other", Tags: []string{"tag:x"}}); err != nil || !st.AllowTailnetMembers {
		t.Fatalf("second enable: %v %v", st, err)
	}
	if len(f.nodes) != 1 || !n.members || n.hostname != DefaultHostname {
		t.Fatal("second enable restarted or renamed the node")
	}
	// Signed in, with HTTPS ready.
	n.set(func(s *ipnstate.Status) {
		s.BackendState, s.AuthURL = "Running", ""
		s.Self = &ipnstate.PeerStatus{DNSName: "rex.fixture.test.", UserID: 7}
		s.User = map[tailcfg.UserID]tailcfg.UserProfile{7: {LoginName: "owner@example.invalid"}}
		s.CurrentTailnet = &ipnstate.TailnetStatus{Name: "example.invalid"}
	})
	n.ready <- "https://rex.fixture.test"
	st = f.waitFor(t, func(s Status) bool { return s.HTTPS != nil && s.HTTPS.State == "available" })
	if got := asJSON(t, st); got != `{"state":"running","dns_name":"rex.fixture.test","account":{"login_name":"owner@example.invalid"},"tailnet_name":"example.invalid","allow_tailnet_members":true,"https":{"state":"available","url":"https://rex.fixture.test"}}` {
		t.Fatalf("running: %s", got)
	}
	// Turning it off keeps the sign-in: the next enable starts the same
	// identity directory without signing out.
	if got := asJSON(t, f.Disable(ctx)); got != `{"state":"disabled","allow_tailnet_members":true}` {
		t.Fatalf("disable: %s", got)
	}
	if !n.closed || n.logouts != 0 {
		t.Fatal("disable did not close the node, or signed it out")
	}
	f.waitFor(t, func(s Status) bool { return s.State == "disabled" })
	if _, err := f.Enable(ctx, EnableRequest{}); err != nil {
		t.Fatal(err)
	}
	if f.nodes[1].cfg.Dir != n.cfg.Dir || f.nodes[1].cfg.AuthKey != "" {
		t.Fatalf("re-enable used %+v", f.nodes[1].cfg)
	}
}

func TestTaggedStatus(t *testing.T) {
	f := newFixture(t, "", "")
	if _, err := f.Enable(t.Context(), EnableRequest{AllowMembers: true, Tags: []string{"tag:rex"}}); err != nil {
		t.Fatal(err)
	}
	n := f.nodes[0]
	if strings.Join(n.cfg.Tags, ",") != "tag:rex" {
		t.Fatalf("tags not advertised: %v", n.cfg.Tags)
	}
	tags := views.SliceOf([]string{"tag:rex"})
	n.set(func(s *ipnstate.Status) {
		s.BackendState = "NeedsMachineAuth"
		s.Self = &ipnstate.PeerStatus{UserID: 9, Tags: &tags}
		s.User = map[tailcfg.UserID]tailcfg.UserProfile{9: {LoginName: "tagged-devices"}}
	})
	st := f.waitFor(t, func(s Status) bool { return s.State == "needs_machine_approval" })
	if st.Account != nil || strings.Join(st.Tags, ",") != "tag:rex" {
		t.Fatalf("tagged node status: %s", asJSON(t, st))
	}
}

func TestCustomControlKeepsItsOwnLogin(t *testing.T) {
	f := newFixture(t, "studio", "https://headscale.example.invalid")
	ctx := t.Context()
	st, err := f.Enable(ctx, EnableRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if st.ControlURL != "https://headscale.example.invalid" || f.nodes[0].cfg.Hostname != "studio" {
		t.Fatalf("custom control: %s %+v", asJSON(t, st), f.nodes[0].cfg)
	}
	f.Disable(ctx)
	if _, err := f.Enable(ctx, EnableRequest{ControlURL: "https://other.example.invalid"}); err != nil {
		t.Fatal(err)
	}
	a, b := filepath.Base(f.nodes[0].cfg.Dir), filepath.Base(f.nodes[1].cfg.Dir)
	if a == b || !strings.HasPrefix(a, "node-") || !strings.HasPrefix(b, "node-") {
		t.Fatalf("control servers share an identity: %s %s", a, b)
	}
}

func TestLoginLogoutRename(t *testing.T) {
	f := newFixture(t, "", "")
	ctx := t.Context()
	if _, err := f.Enable(ctx, EnableRequest{}); err != nil {
		t.Fatal(err)
	}
	n := f.nodes[0]
	n.set(func(s *ipnstate.Status) { s.BackendState = "NeedsLogin" })
	f.waitFor(t, func(s Status) bool { return s.State == "needs_login" })
	for range 2 {
		if st, err := f.Login(ctx); err != nil || st.State != "needs_login" {
			t.Fatalf("login: %v %v", st, err)
		}
	}
	if n.logins != 1 {
		t.Fatalf("a sign-in under way was requested %d times", n.logins)
	}

	if _, err := f.Rename(ctx, "-bad"); statusCode(err) != 400 {
		t.Fatalf("invalid name: %v", err)
	}
	if _, err := f.Rename(ctx, "studio"); err != nil || n.hostname != "studio" {
		t.Fatalf("rename: %v", err)
	}

	n.logoutErr = errors.New("control unreachable")
	if _, err := f.Logout(ctx); statusCode(err) != 500 || f.Status(ctx).State == "disabled" {
		t.Fatalf("a failed logout must keep the node on: %v", err)
	}
	n.logoutErr = nil
	if st, err := f.Logout(ctx); err != nil || st.State != "disabled" || !n.closed {
		t.Fatalf("logout: %v %v", st, err)
	}
	// The renamed hostname is used until the server exits.
	if _, err := f.Enable(ctx, EnableRequest{}); err != nil || f.nodes[1].cfg.Hostname != "studio" {
		t.Fatalf("enable after rename: %v %+v", err, f.nodes[1].cfg)
	}
}

func TestHTTPSFailureTurnsOff(t *testing.T) {
	f := newFixture(t, "", "")
	ctx := t.Context()
	if _, err := f.Enable(ctx, EnableRequest{}); err != nil {
		t.Fatal(err)
	}
	f.nodes[0].serve <- errors.New("enable MagicDNS and HTTPS certificates for this tailnet")
	st := f.waitFor(t, func(s Status) bool { return s.State == "disabled" })
	if got := asJSON(t, st); got != `{"error":"enable MagicDNS and HTTPS certificates for this tailnet","state":"disabled","allow_tailnet_members":false}` {
		t.Fatalf("after failure: %s", got)
	}
	if !f.nodes[0].closed {
		t.Fatal("failed node left running")
	}
	if st, err := f.Enable(ctx, EnableRequest{}); err != nil || st.Error != "" {
		t.Fatalf("the next enable must clear the error: %v %v", st, err)
	}
}

func TestEnableAfterClose(t *testing.T) {
	f := newFixture(t, "", "")
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Enable(t.Context(), EnableRequest{}); statusCode(err) != 409 {
		t.Fatalf("enable while shutting down: %v", err)
	}
}
