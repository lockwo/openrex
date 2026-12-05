package server

import (
	"context"
	"encoding/json"
	"time"

	"github.com/lockwo/openrex/internal/apihistory"
	"github.com/lockwo/openrex/internal/config"
)

// prompt puts an action's rex.ui question to every connected app that
// isn't showing another one, and waits for the first answer. Apps that were
// asked and didn't answer get client_prompt_ended when it closes.
func (s *Server) prompt(ctx context.Context, action string, p *config.Prompt, timeout time.Duration) (json.RawMessage, string, string) {
	// Rex asks only the apps whose revision has the prompt events.
	since, _ := apihistory.Since("client_prompt_requested")
	var apps []string
	for _, v := range s.allClients(ClientQuery{Kinds: []string{"app"}, MinRevision: since}) {
		if id, _ := v["client_id"].(string); id != "" {
			apps = append(apps, id)
		}
	}
	if len(apps) == 0 {
		return nil, "no_client", ""
	}
	s.cfg.mu.Lock()
	if s.cfg.prompting == nil {
		s.cfg.prompting = map[string]bool{}
	}
	var free []string
	for _, id := range apps {
		if !s.cfg.prompting[id] {
			free = append(free, id)
			s.cfg.prompting[id] = true
		}
	}
	s.cfg.mu.Unlock()
	if len(free) == 0 {
		return nil, "busy", ""
	}
	done := make(chan callReply, len(free))
	validate := func(raw json.RawMessage) string { return p.Accept(raw) }
	calls := make([]*clientCall, len(free))
	for i, id := range free {
		calls[i] = s.startCallWith(id, done, validate)
		s.emitTo(id, "client_prompt_requested", struct {
			CallID    string         `json:"call_id"`
			Action    string         `json:"action"`
			Prompt    *config.Prompt `json:"prompt"`
			TimeoutMS int64          `json:"timeout_ms"`
		}{calls[i].id, action, p, timeout.Milliseconds()})
	}
	var answered *clientCall
	var result json.RawMessage
	reason, detail := "", ""
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	refused, lost := 0, 0
wait:
	for {
		select {
		case r := <-done:
			if r.err == nil {
				answered, result = r.from, r.result
				break wait
			}
			switch r.err.code {
			case "not_supported":
				refused++
			case "client_unavailable":
				lost++
			default:
				answered, reason, detail = r.from, "failed", "the client could not show the prompt: "+r.err.message
				break wait
			}
			if refused+lost == len(free) {
				reason = "unsupported"
				if lost == len(free) {
					reason = "no_client"
				}
				break wait
			}
		case <-timer.C:
			reason = "timeout"
			break wait
		case <-ctx.Done():
			reason = "failed"
			detail = "the action stopped before anyone answered"
			break wait
		}
	}
	ended := reason
	if result != nil {
		ended = "answered"
		var c struct{ Cancelled bool }
		if json.Unmarshal(result, &c) == nil && c.Cancelled {
			ended = "cancelled"
		}
	}
	for _, c := range calls {
		if c != answered && s.endCall(c) {
			s.emitTo(c.target, "client_prompt_ended", struct {
				CallID string `json:"call_id"`
				Reason string `json:"reason"`
			}{c.id, ended})
		}
	}
	s.cfg.mu.Lock()
	for _, id := range free {
		delete(s.cfg.prompting, id)
	}
	s.cfg.mu.Unlock()
	return result, reason, detail
}
