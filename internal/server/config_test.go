package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestConfigReloadKeymapAndActions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "init.lua")
	write := func(src string) {
		if err := os.WriteFile(path, []byte(src), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`rex.bind("cmd+e", "dev")
rex.action{ name = "dev", title = "Dev", run = function(ctx, args) rex.client.queue("pane.zoom") return { origin = ctx.origin, client = ctx.client_id } end }`)
	s := New()
	s.UseConfig(path)
	ctx := context.Background()
	call := func(method, payload string) (string, error) {
		v, err := s.RexCall(ctx, "client:test", method, json.RawMessage(payload))
		b, _ := json.Marshal(v)
		return string(b), err
	}
	got, err := call("client.action", `{"action":"dev","origin":"weird"}`)
	if err != nil || got != `{"result":{"client":"client:test","origin":"api"},"client_actions":[{"action":"pane.zoom"}]}` {
		t.Fatalf("client.action = %s, %v", got, err)
	}
	var km struct {
		Bindings []struct{ Action, Source string }
		Config   struct {
			Generation int    `json:"generation"`
			Exists     bool   `json:"exists"`
			Instance   string `json:"instance_id"`
		}
	}
	got, _ = call("client.keymap", `{"actions":[{"name":"pane.zoom"}]}`)
	_ = json.Unmarshal([]byte(got), &km)
	if len(km.Bindings) != 1 || km.Bindings[0].Source != "init.lua:1" || km.Config.Generation != 1 || !km.Config.Exists || km.Config.Instance != s.InstanceID {
		t.Fatalf("keymap %s", got)
	}
	if a := s.RexActions("client:test"); len(a) != 1 || a[0].Name != "pane.zoom" {
		t.Errorf("declared actions %+v", a)
	}
	// A load that fails keeps the last good actions; the generation still counts.
	tail := s.Events.Tail()
	write("syntax error")
	got, err = call("server.config_reload", `{}`)
	if err != nil || got != `{"generation":2,"diagnostics":[{"severity":"error","source":"init.lua:1","message":"parse error near 'error'"}]}` {
		t.Fatalf("reload = %s, %v", got, err)
	}
	if b, _ := s.Events.Watch(tail); len(b.Events) != 1 || b.Events[0].Kind != "config.keymap_changed" {
		t.Errorf("events %+v", b.Events)
	}
	if _, err := call("client.action", `{"action":"dev"}`); err != nil {
		t.Errorf("last good action: %v", err)
	}
	if st := s.ConfigStatus(); st["generation"] != 2 {
		t.Errorf("status %v", st)
	}
	for method, payload := range map[string]string{
		"client.action":  `{"action":"nosuch"}`,
		"client.perform": `{"client_id":"client:00000000-0000-4000-8000-000000000000","action":"x"}`,
		"client.reply":   `{"call_id":"1","result":null}`,
	} {
		if _, err := call(method, payload); faultCode(err) != 404 {
			t.Errorf("%s: %v", method, err)
		}
	}
}

func TestKeySpellings(t *testing.T) {
	for _, tc := range []struct {
		k                keyEvent
		layout, physical string
	}{
		{keyEvent{Key: "key_g", Mods: "ctrl", UnshiftedCode: 103}, "ctrl+g", "ctrl+[KeyG]"},
		{keyEvent{Key: "key_g", Mods: "ctrl"}, "ctrl+g", "ctrl+[KeyG]"},
		{keyEvent{Key: "bracket_right", Mods: "shift+super", UnshiftedCode: 93}, "shift+cmd+]", "shift+cmd+[BracketRight]"},
		{keyEvent{Key: "arrow_left", Mods: "alt+super"}, "alt+cmd+left", "alt+cmd+[ArrowLeft]"},
		{keyEvent{Key: "unidentified", Mods: "ctrl", UnshiftedCode: 103}, "ctrl+g", "ctrl+[Unidentified]"},
	} {
		if l, p := tc.k.spellings(); l != tc.layout || p != tc.physical {
			t.Errorf("%+v: %q %q", tc.k, l, p)
		}
	}
}

func TestRemoteCallsGoThroughTheClient(t *testing.T) {
	path := filepath.Join(t.TempDir(), "init.lua")
	if err := os.WriteFile(path, []byte(`rex.action{ name = "remote", title = "R", run = function() local v, e = rex.server("other").call("session.list", {}) return { v = v, e = e } end }`), 0600); err != nil {
		t.Fatal(err)
	}
	s := New()
	s.UseConfig(path)
	tail := s.Events.Tail()
	done := make(chan string)
	go func() {
		v, err := s.RexCall(context.Background(), "client:a", "client.action", json.RawMessage(`{"action":"remote","servers":[{"name":"other","id":"srv-1"}]}`))
		b, _ := json.Marshal(v)
		done <- string(b) + fmt.Sprint(err)
	}()
	var payload json.RawMessage
	for payload == nil {
		batch, wake := s.Events.Watch(tail)
		for _, e := range batch.Events {
			if e.Kind == "client.request" {
				payload = e.Payload
			}
		}
		tail = batch.Next
		if payload == nil {
			<-wake
		}
	}
	if string(payload) != `{"payload":{"call_id":"1","server":"srv-1","method":"session.list","args":{}},"target":"client:a","type":"client_call_requested"}` {
		t.Fatalf("event %s", payload)
	}
	if _, err := s.RexCall(context.Background(), "client:a", "client.reply", json.RawMessage(`{"call_id":"1","result":{"sessions":[]}}`)); err != nil {
		t.Fatal(err)
	}
	if got := <-done; got != `{"result":{"v":{"sessions":[]}},"client_actions":[]}<nil>` {
		t.Errorf("result %s", got)
	}
}
