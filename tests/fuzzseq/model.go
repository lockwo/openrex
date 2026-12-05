package main

import (
	"encoding/json"
	"strconv"
	"strings"
)

// model is what a side's last snapshot showed, in the order the server
// listed it. Steps pick their targets from it by position, so the same
// step picks corresponding targets on both servers while their snapshots
// agree.
type model struct {
	sessions []sessionModel
}

type sessionModel struct {
	ID, Label string
	Windows   []windowModel
	Blocks    []blockModel
}

type windowModel struct {
	ID     string `json:"window_id"`
	Label  string `json:"label"`
	Layers []struct {
		ID   string `json:"layer_id"`
		Kind string `json:"kind"`
	} `json:"layers"`
}

type blockModel struct {
	ID        string `json:"block_id"`
	Label     string `json:"label"`
	Placement string `json:"placement"`
}

// section is one part of a step's record, raw until the step normalizes it.
type section struct{ name, body string }

// snapshot reads the whole state through the CLI (ls, and window ls and
// block ls for each session) and the control API (each session's clients),
// refreshes the model, and returns the raw sections.
func (s *side) snapshot() []section {
	ls := s.cli("ls", "--json")
	var list struct {
		Sessions []struct {
			ID    string `json:"session_id"`
			Label string `json:"label"`
		} `json:"sessions"`
	}
	_ = json.Unmarshal([]byte(ls.stdout), &list)
	m := model{}
	sections := []section{{"ls", resultText(ls)}}
	for _, x := range list.Sessions {
		sm := sessionModel{ID: x.ID, Label: x.Label}
		// The session's clients first: the CLI calls below attach to the
		// session, and either server may still list one of them for a
		// moment after it exited. On a loaded Linux VM Rex itself listed
		// it or not from one run to the next (seeds 8-11, Rex differing
		// from itself up to 3 of 3 times).
		c := s.actor.call("session.list_clients", object{"session_id": x.ID})
		w := s.cli("window", "ls", "-s", x.ID, "--json")
		var view struct {
			Windows []windowModel `json:"windows"`
		}
		_ = json.Unmarshal([]byte(w.stdout), &view)
		sm.Windows = view.Windows
		b := s.cli("block", "ls", "-s", x.ID, "--json")
		var blocks struct {
			Blocks []blockModel `json:"blocks"`
		}
		_ = json.Unmarshal([]byte(b.stdout), &blocks)
		sm.Blocks = blocks.Blocks
		sections = append(sections, section{"windows", resultText(w)}, section{"blocks", resultText(b)}, section{"clients", apiText(c)})
		m.sessions = append(m.sessions, sm)
	}
	s.model = m
	for _, sec := range sections {
		s.learn(sec.body)
	}
	s.learnLabels()
	return sections
}

func (s *side) learnLabels() {
	add := func(l string) {
		if reGenLabel.MatchString(l) {
			s.genLabels[l] = true
		}
	}
	for _, x := range s.model.sessions {
		add(x.Label)
		for _, w := range x.Windows {
			add(w.Label)
		}
		for _, b := range x.Blocks {
			add(b.Label)
		}
	}
}

// resultText shows a CLI invocation's exit status and output.
func resultText(r cliResult) string {
	var sb strings.Builder
	sb.WriteString(r.stdout)
	if r.code != 0 || strings.TrimSpace(r.stderr) != "" {
		sb.WriteString("\nexit ")
		sb.WriteString(strconv.Itoa(r.code))
		sb.WriteString("\nstderr ")
		sb.WriteString(r.stderr)
	}
	return sb.String()
}

// apiText shows a control API answer: its payload, or its error.
func apiText(m message) string {
	if len(m.Error) > 0 {
		var e struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			Status  int    `json:"status"`
		}
		_ = json.Unmarshal(m.Error, &e)
		return "error status=" + strconv.Itoa(e.Status) + " code=" + e.Code + " message=" + e.Message
	}
	return string(m.Payload)
}

// floatingLayers lists the session's floating layers, window by window.
func (sm *sessionModel) floatingLayers() []string {
	var r []string
	for _, w := range sm.Windows {
		for _, l := range w.Layers {
			if l.Kind != "tiled" {
				r = append(r, l.ID)
			}
		}
	}
	return r
}

// allLayers lists every layer of the session, tiled ones included.
func (sm *sessionModel) allLayers() []string {
	var r []string
	for _, w := range sm.Windows {
		for _, l := range w.Layers {
			r = append(r, l.ID)
		}
	}
	return r
}
