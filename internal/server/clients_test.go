package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type presenceCall struct {
	method, path, body string
	headers            map[string]string
}

func (p presenceCall) do(t *testing.T, s *Server, code int, out any) {
	t.Helper()
	r := httptest.NewRequest(p.method, "/api/"+p.path, strings.NewReader(p.body))
	for k, v := range p.headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != code {
		t.Fatalf("%s %s: HTTP %d: %s", p.method, p.path, w.Code, w.Body)
	}
	if out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			t.Fatal(err)
		}
	}
}

func clientHeaders(id, kind, session string) map[string]string {
	h := map[string]string{ClientHeader: id, ClientInfoHeader: `{"kind":"` + kind + `","name":"test"}`}
	if session != "" {
		h[SessionHeader] = session
	}
	return h
}

type listed struct {
	Clients []struct {
		ID        string     `json:"client_id"`
		Info      ClientInfo `json:"info"`
		Sessions  []string   `json:"session_ids"`
		Connected time.Time  `json:"connected_at"`
		Principal struct {
			Kind, Transport, Display string
		} `json:"principal"`
	} `json:"clients"`
}

func TestHTTPClientPresence(t *testing.T) {
	// Cleanups run last-first: the shell's working directory must outlive
	// Close, which waits for the shell, or Windows refuses to delete it.
	dir := t.TempDir()
	s := New()
	t.Cleanup(func() { s.Close() })
	stopped := false
	s.StopHook(func() { stopped = true })
	id, err := s.create("sessions", launch{Label: "work", CWD: dir, Argv: shellScript("read x", "set /p x=")})
	if err != nil {
		t.Fatal(err)
	}
	const browser = "client:00000000-0000-4000-8000-00000000000a"
	const cli = "client:00000000-0000-4000-8000-00000000000b"
	after := s.Events.Tail()
	presenceCall{"GET", "sessions", "", clientHeaders(browser, "app", id.Session)}.do(t, s, 200, nil)

	list := func(headers map[string]string) listed {
		var v listed
		presenceCall{"POST", "rpc", `{"method":"session.list_clients","payload":{"session_id":"` + id.Session + `"}}`, headers}.do(t, s, 200, &v)
		return v
	}
	// The browser lingers after its request; an anonymous caller is not listed.
	got := list(nil)
	if len(got.Clients) != 1 || got.Clients[0].ID != browser || got.Clients[0].Info.Kind != "app" || got.Clients[0].Principal.Kind != "anonymous" || got.Clients[0].Sessions != nil {
		t.Fatalf("browser not listed as attached: %+v", got)
	}
	// A CLI invocation is attached while its own request runs, as a Rex CLI
	// that attached to inspect a session is.
	got = list(clientHeaders(cli, "cli", id.Session))
	if len(got.Clients) != 2 || got.Clients[0].ID != browser || got.Clients[1].ID != cli {
		t.Fatalf("inspecting CLI missing or misordered: %+v", got)
	}
	if got = list(nil); len(got.Clients) != 1 {
		t.Fatalf("CLI outlived its request: %+v", got)
	}
	var all listed
	presenceCall{"POST", "rpc", `{"method":"client.list","payload":{"kinds":["app"]}}`, nil}.do(t, s, 200, &all)
	if len(all.Clients) != 1 || len(all.Clients[0].Sessions) != 1 || all.Clients[0].Sessions[0] != id.Session {
		t.Fatalf("client.list: %+v", all)
	}

	var refusal struct{ Error string }
	presenceCall{"POST", "rpc", `{"method":"server.stop","payload":{"if_idle":true}}`, clientHeaders(cli, "cli", "")}.do(t, s, 409, &refusal)
	if refusal.Error != "the server has 1 session and 1 other client connection" || stopped {
		t.Fatalf("if_idle ignored the browser: %q", refusal.Error)
	}

	presenceCall{"DELETE", "clients/" + browser, "", nil}.do(t, s, 204, nil)
	if got = list(nil); len(got.Clients) != 0 {
		t.Fatalf("browser still listed after leaving: %+v", got)
	}
	// A request already on its way when the tab said goodbye is served but
	// does not list the tab again.
	presenceCall{"GET", "sessions", "", clientHeaders(browser, "app", id.Session)}.do(t, s, 200, nil)
	if got = list(nil); len(got.Clients) != 0 {
		t.Fatalf("late request revived a departed client: %+v", got)
	}
	batch, _ := s.Events.Watch(after)
	var kinds []string
	for _, e := range batch.Events {
		if strings.HasPrefix(e.Kind, "client.") && strings.Contains(string(e.Payload), browser) {
			kinds = append(kinds, e.Kind)
		}
	}
	if strings.Join(kinds, " ") != "client.joined client.connected client.disconnected client.left" {
		t.Fatalf("browser presence events: %v", kinds)
	}

	for _, h := range []map[string]string{
		{ClientHeader: "client:../../etc"},
		{ClientHeader: browser, ClientInfoHeader: `{"kind":"app\u0007"}`},
		{ClientHeader: browser, SessionHeader: "window:x"},
	} {
		presenceCall{"GET", "sessions", "", h}.do(t, s, http.StatusBadRequest, nil)
	}
}
