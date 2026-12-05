package script

import (
	"encoding/json"
	"errors"
	"strings"
)

// subscribe starts the script's events, as Rex does the first time a
// script waits or listens: a script scoped to one session attached it at
// start, any other attaches to every session.
func (r *runtime) subscribe() error {
	if r.subscribed {
		return nil
	}
	r.subscribed = true
	c := r.client
	if err := c.connect(); err != nil {
		return err
	}
	if r.scope == "" {
		all, err := c.call("session.attach_all", object{"event_scope": "all"})
		if err != nil {
			return err
		}
		sessions, _ := all["sessions"].([]any)
		for _, v := range sessions {
			row, _ := v.(object)
			sid, _ := row["session_id"].(string)
			if _, err := c.call("session.attach", object{"session_id": sid}); err != nil {
				return err
			}
		}
	}
	go func() {
		for {
			select {
			case raw, ok := <-c.conn.Events:
				if !ok {
					r.cancel(&exitError{4, errors.New(c.conn.Lost())})
					return
				}
				select {
				case r.feed <- raw:
				case <-r.ctx.Done():
					return
				default:
					r.cancel(&exitError{1, errors.New("event queue exhausted while the script was busy")})
					return
				}
			case <-r.ctx.Done():
				return
			}
		}
	}()
	return nil
}

type notice struct {
	topic, session, block string
	value                 object
}

func (n notice) matches(name string) bool { return n.topic == name || n.value["type"] == name }
func eventName(s string) string           { return strings.TrimPrefix(s, "com.superlogical.") }

// unpack reads one event as the server sent it into what handlers see:
// the event's own fields, its payload, its type, and where it came from.
func unpack(raw json.RawMessage) (notice, error) {
	var top struct {
		Type    string          `json:"type"`
		Payload json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal(raw, &top); err != nil {
		return notice{}, err
	}
	n := notice{topic: top.Type}
	source := "server"
	body := top.Payload
	if top.Type == "session_event" {
		var se struct {
			Session string `json:"session_id"`
			Event   struct {
				Type    string          `json:"type"`
				Payload json.RawMessage `json:"payload"`
			} `json:"event"`
		}
		if err := json.Unmarshal(top.Payload, &se); err != nil {
			return notice{}, err
		}
		n.topic, n.session, source, body = se.Event.Type, se.Session, "session", se.Event.Payload
	}
	var payload object
	if len(body) > 0 {
		if err := json.Unmarshal(body, &payload); err != nil {
			return notice{}, err
		}
	}
	if payload == nil {
		payload = object{}
	}
	v := object{}
	for k, value := range payload {
		v[k] = value
	}
	n.block, _ = payload["block_id"].(string)
	typ := n.topic
	if typ == "block_event" {
		// A block event's own payload is what its handlers get, under the
		// creator's name for the event.
		creator, _ := payload["creator_name"].(string)
		name, _ := payload["name"].(string)
		inner, _ := payload["payload"].(object)
		if inner == nil {
			inner = object{}
		}
		for k, value := range inner {
			v[k] = value
		}
		payload = inner
		n.topic = eventName(creator) + "." + name
	}
	v["payload"], v["type"], v["source"] = payload, typ, source
	if n.session != "" {
		v["session_id"] = n.session
	}
	if n.block != "" {
		v["block_id"] = n.block
	}
	n.value = v
	return n, nil
}
