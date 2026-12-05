package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type side struct {
	binary, root, socket string
	candidate            bool
	cmd                  *exec.Cmd
	actor, peer          *client
	ids                  map[string]string
}

// lifecycle keeps a server start and the exit path apart, so a signal
// arriving while a server is starting cannot leave that server running.
var lifecycle sync.Mutex

func (s *side) start() error {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	for _, p := range []string{"home", "config", "state", "run", "data", "cache"} {
		if err := os.MkdirAll(filepath.Join(s.root, p), 0700); err != nil {
			return err
		}
	}
	s.socket = filepath.Join(s.root, "control")
	args := []string{"server", "run", "--listen", "unix://" + s.socket, "--restore=false", "--state-dir", filepath.Join(s.root, "state")}
	if s.candidate {
		args = append(args, "--http-listen", "127.0.0.1:0")
	}
	s.cmd = exec.Command(s.binary, args...)
	s.cmd.Dir = filepath.Join(s.root, "home")
	s.cmd.Env = append(os.Environ(), "HOME="+filepath.Join(s.root, "home"), "XDG_CONFIG_HOME="+filepath.Join(s.root, "config"), "XDG_STATE_HOME="+filepath.Join(s.root, "state"), "XDG_RUNTIME_DIR="+filepath.Join(s.root, "run"), "REX_RUNTIME_DIR="+filepath.Join(s.root, "run"), "XDG_DATA_HOME="+filepath.Join(s.root, "data"), "XDG_CACHE_HOME="+filepath.Join(s.root, "cache"), "SHELL=/bin/sh")
	log, err := os.OpenFile(filepath.Join(s.root, "server.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer log.Close()
	s.cmd.Stdout, s.cmd.Stderr = log, log
	if err = s.cmd.Start(); err != nil {
		return err
	}
	for range 100 {
		if c, e := connect(s.socket, "audit-probe"); e == nil {
			c.close()
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("temporary server did not become ready")
}
func (s *side) stop() {
	s.actor.close()
	s.peer.close()
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Signal(os.Interrupt)
		done := make(chan struct{})
		go func() { _ = s.cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			_ = s.cmd.Process.Kill()
			<-done
		}
	}
	_ = os.Remove(s.socket)
}
func (s *side) terminal(label string) object {
	return object{"block": object{"flavor": "com.superlogical.terminal.shell", "label": label, "options": object{"shell": "none", "command": []string{"/bin/cat"}, "working_dir": filepath.Join(s.root, "home")}}}
}
func onboarding(label string) object {
	return object{"block": object{"flavor": "com.superlogical.onboarding.onboarding", "label": label}}
}
func (s *side) fixture() error {
	if s.actor != nil {
		m := s.actor.call("session.list", object{})
		if len(m.Error) > 0 {
			s.stop()
			if err := s.start(); err != nil {
				return err
			}
		} else {
			var v struct {
				Sessions []struct {
					ID string `json:"session_id"`
				} `json:"sessions"`
			}
			_ = json.Unmarshal(m.Payload, &v)
			for _, x := range v.Sessions {
				s.actor.call("session.destroy", object{"session_id": x.ID})
			}
		}
		s.actor.close()
		s.peer.close()
	}
	var err error
	s.actor, err = connect(s.socket, "actor")
	if err != nil {
		return err
	}
	s.peer, err = connect(s.socket, "peer")
	if err != nil {
		return err
	}
	s.ids = map[string]string{"$client": s.peer.id, "$actor": s.actor.id}
	a := s.actor.must("session.create", object{"label": "alpha", "initial_windows": []any{object{"window_label": "one", "layout": s.terminal("first")}}})
	s.ids["$session"] = a["session_id"].(string)
	w := a["initial_windows"].([]any)[0].(map[string]any)
	s.ids["$window"] = w["window_id"].(string)
	s.ids["$block"] = w["block_ids"].([]any)[0].(string)
	s.actor.must("session.attach", object{"session_id": s.ids["$session"]})
	sp := s.actor.must("session.new_split", object{"session_id": s.ids["$session"], "anchor_id": s.ids["$block"], "direction": "horizontal", "side": "after", "layout": s.terminal("second")})
	s.ids["$other_block"] = sp["block_ids"].([]any)[0].(string)
	w2 := s.actor.must("session.new_window", object{"session_id": s.ids["$session"], "window_label": "two", "layout": s.terminal("third")})
	s.ids["$other_window"] = w2["window_id"].(string)
	b := s.actor.must("session.create", object{"label": "beta", "initial_windows": []any{object{"window_label": "destination", "layout": s.terminal("destination")}}})
	s.ids["$other_session"] = b["session_id"].(string)
	l := s.actor.must("session.new_layer", object{"session_id": s.ids["$session"], "window_id": s.ids["$window"], "bounds": []float64{.1, .1, .6, .5}, "layout": s.terminal("floating")})
	s.ids["$layer"] = l["layer_id"].(string)
	s.actor.must("session.focus_block", object{"session_id": s.ids["$session"], "block_id": s.ids["$block"]})
	s.actor.must("session.own_block", object{"session_id": s.ids["$session"]})
	for _, v := range []struct {
		key, flavor string
		options     object
	}{{"$onboarding", "com.superlogical.onboarding.onboarding", object{}}, {"$fs", "com.superlogical.fs.fs", object{"working_dir": filepath.Join(s.root, "home")}}, {"$tunnel", "com.superlogical.tunnel.dial", object{"path": filepath.Join(s.root, "unused.sock")}}} {
		r := s.actor.must("session.new_block", object{"session_id": s.ids["$session"], "flavor": v.flavor, "label": strings.TrimPrefix(v.key, "$"), "options": v.options})
		s.ids[v.key] = r["block_id"].(string)
	}
	_ = os.WriteFile(filepath.Join(s.root, "home", "sample.txt"), []byte("audit\n"), 0600)
	// Terminal blocks report their first foreground process a moment after
	// they start: wait for the event stream to go quiet so those events don't
	// leak into the first case.
	deadline := time.Now().Add(3 * time.Second)
	for {
		time.Sleep(250 * time.Millisecond)
		if len(s.actor.drain())+len(s.peer.drain()) == 0 || time.Now().After(deadline) {
			return nil
		}
	}
}
func (s *side) expand(v any) any {
	switch x := v.(type) {
	case string:
		if id, ok := s.ids[x]; ok {
			return id
		}
		if x == "$home" {
			return filepath.Join(s.root, "home")
		}
		if x == "$file" {
			return filepath.Join(s.root, "home", "sample.txt")
		}
		if x == "$layout" {
			return s.terminal("new")
		}
		return x
	case map[string]any:
		r := object{}
		for k, v := range x {
			r[k] = s.expand(v)
		}
		return r
	case []any:
		r := make([]any, len(x))
		for i, v := range x {
			r[i] = s.expand(v)
		}
		return r
	default:
		return v
	}
}
