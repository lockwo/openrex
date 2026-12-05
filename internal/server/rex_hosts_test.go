package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"testing"
)

func rexJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func faultCode(err error) int {
	var f *fault
	if errors.As(err, &f) {
		return f.code
	}
	return 0
}

func hostEvents(s *Server, after uint64) []string {
	batch, _ := s.Events.Watch(after)
	var hashes []string
	for _, e := range batch.Events {
		if e.Kind == "hosts.changed" {
			var p struct {
				Hash string `json:"hash"`
			}
			_ = json.Unmarshal(e.Payload, &p)
			hashes = append(hashes, p.Hash)
		}
	}
	return hashes
}

func TestRexHosts(t *testing.T) {
	ctx := context.Background()
	bare := New()
	defer bare.Close()
	// A server without a state directory lists only declared hosts and
	// cannot store any.
	if v, err := bare.RexCall(ctx, "", "hosts.list", nil); err != nil || rexJSON(t, v) != `{"hosts":[],"hash":"4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"}` {
		t.Errorf("list without a state directory: %s %v", rexJSON(t, v), err)
	}
	for _, m := range []string{"hosts.put", "hosts.remove"} {
		if _, err := bare.RexCall(ctx, "", m, json.RawMessage(`{"host":{"label":"a","endpoints":["x"]},"id":"host:0199abcd-1234-7abc-8def-0123456789ab"}`)); faultCode(err) != 501 {
			t.Errorf("%s without a state directory: %v", m, err)
		}
	}

	s := New()
	defer s.Close()
	s.UseHostsDir(t.TempDir())
	empty, err := s.RexCall(ctx, "", "hosts.list", nil)
	if err != nil || rexJSON(t, empty) != `{"hosts":[],"hash":"4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"}` {
		t.Fatalf("empty list: %s %v", rexJSON(t, empty), err)
	}
	cursor := s.Events.Tail()
	const host = `{"host":{"id":"host:0199abcd-1234-7abc-8def-0123456789ab","label":"studio","endpoints":["studio.example"],"x":[1, 2]}}`
	put, err := s.RexCall(ctx, "", "hosts.put", json.RawMessage(host))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Host map[string]json.RawMessage `json:"host"`
		Hash string                     `json:"hash"`
	}
	if err := json.Unmarshal([]byte(rexJSON(t, put)), &got); err != nil || string(got.Host["x"]) != "[1,2]" || got.Host["updated_at"] == nil {
		t.Fatalf("put: %s %v", rexJSON(t, put), err)
	}
	// The same host again changes nothing and sends no event.
	if _, err := s.RexCall(ctx, "", "hosts.put", json.RawMessage(host)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RexCall(ctx, "", "hosts.put", json.RawMessage(`{"host":{"label":"STUDIO","endpoints":["q"]}}`)); faultCode(err) != 409 {
		t.Fatalf("label conflict: %v", err)
	}
	if _, err := s.RexCall(ctx, "", "hosts.put", json.RawMessage(`{"host":{"label":"x","endpoints":["tcp://x"]}}`)); faultCode(err) != 400 || err.Error() != `host record endpoints[0]: unsupported server endpoint scheme "tcp"` {
		t.Fatalf("bad endpoint: %v", err)
	}
	list, _ := s.RexCall(ctx, "", "hosts.list", json.RawMessage(`{"ignored":true}`))
	var listed struct {
		Hash string `json:"hash"`
	}
	_ = json.Unmarshal([]byte(rexJSON(t, list)), &listed)
	if listed.Hash != got.Hash {
		t.Fatal("put and list report different hashes for one list")
	}
	removed, err := s.RexCall(ctx, "", "hosts.remove", json.RawMessage(`{"id":"host:0199ABCD-1234-7abc-8def-0123456789ab"}`))
	if err != nil || rexJSON(t, removed) != `{"removed":true,"hash":"4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"}` {
		t.Fatalf("remove: %s %v", rexJSON(t, removed), err)
	}
	if again, _ := s.RexCall(ctx, "", "hosts.remove", json.RawMessage(`{"id":"host:0199abcd-1234-7abc-8def-0123456789ab"}`)); rexJSON(t, again) != `{"removed":false,"hash":"4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"}` {
		t.Fatalf("second remove: %s", rexJSON(t, again))
	}
	if hashes := hostEvents(s, cursor); len(hashes) != 2 || hashes[0] != got.Hash || hashes[1] != "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945" {
		t.Fatalf("hosts.changed events: %v", hashes)
	}
}

// fakeTailscale records calls and answers like a node that is off.
type fakeTailscale struct{ enabled []TailscaleEnable }

func (f *fakeTailscale) Status(context.Context) any { return map[string]any{"state": "fixture"} }
func (f *fakeTailscale) Enable(_ context.Context, e TailscaleEnable) (any, error) {
	f.enabled = append(f.enabled, e)
	return map[string]any{"state": "starting"}, nil
}
func (f *fakeTailscale) Disable(context.Context) any { return map[string]any{"state": "disabled"} }
func (f *fakeTailscale) Login(context.Context) (any, error) {
	return nil, codedError{409, "enable Tailscale before requesting a sign-in link"}
}
func (f *fakeTailscale) Logout(context.Context) (any, error) {
	return map[string]any{"state": "disabled"}, nil
}
func (f *fakeTailscale) Rename(context.Context, string) (any, error) {
	return nil, codedError{400, "bad name"}
}

type codedError struct {
	status int
	text   string
}

func (e codedError) Error() string   { return e.text }
func (e codedError) StatusCode() int { return e.status }

func TestRexTailscale(t *testing.T) {
	ctx := context.Background()
	s := New()
	defer s.Close()
	if got := rexJSON(t, s.TailscaleStatus(ctx)); got != `{"allow_tailnet_members":false,"state":"disabled"}` {
		t.Fatalf("status without control: %s", got)
	}
	if _, err := s.RexCall(ctx, "", "server.tailscale.disable", nil); faultCode(err) != 501 {
		t.Fatalf("without control: %v", err)
	}
	f := &fakeTailscale{}
	s.UseTailscale(f)
	res, err := s.RexCall(ctx, "", "server.tailscale.enable", json.RawMessage(`{"allow_tailnet_members":true,"hostname":"studio","auth_key":"k","advertise_tags":["tag:a"],"control_url":"https://c.example","x":1}`))
	if err != nil || rexJSON(t, res) != `{"tailscale":{"state":"starting"}}` {
		t.Fatalf("enable: %s %v", rexJSON(t, res), err)
	}
	if e := f.enabled[0]; !e.AllowMembers || e.Hostname != "studio" || e.AuthKey != "k" || e.Tags[0] != "tag:a" || e.ControlURL != "https://c.example" {
		t.Fatalf("enable request: %+v", e)
	}
	if _, err := s.RexCall(ctx, "", "server.tailscale.enable", json.RawMessage(`{"allow_tailnet_members":"no"}`)); faultCode(err) != 400 || err.Error() != `netapi: decoding args for "server.tailscale.enable": json: cannot unmarshal string into Go struct field ServerTailscaleEnableInput.allow_tailnet_members of type bool` {
		t.Fatalf("bad enable: %v", err)
	}
	if _, err := s.RexCall(ctx, "", "server.tailscale.login", nil); faultCode(err) != 409 {
		t.Fatalf("login status: %v", err)
	}
	if _, err := s.RexCall(ctx, "", "server.tailscale.rename", json.RawMessage(`{"hostname":"-x"}`)); faultCode(err) != 400 {
		t.Fatalf("rename status: %v", err)
	}
	// Over the tailnet or any other non-loopback connection, the methods are
	// refused; loopback HTTP and the native socket are accepted.
	remote := context.WithValue(ctx, http.LocalAddrContextKey, &net.TCPAddr{IP: net.ParseIP("100.64.0.1"), Port: 443})
	if _, err := s.RexCall(remote, "", "server.tailscale.disable", nil); faultCode(err) != 403 {
		t.Fatalf("remote caller: %v", err)
	}
	local := context.WithValue(ctx, http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 7731})
	if res, err := s.RexCall(local, "", "server.tailscale.disable", nil); err != nil || rexJSON(t, res) != `{"tailscale":{"state":"disabled"}}` {
		t.Fatalf("loopback caller: %v", err)
	}
}
