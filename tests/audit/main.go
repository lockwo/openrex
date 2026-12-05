// Command audit compares OpenRex with the reference Rex server at the
// control protocol level. From the reference server's /api/help it
// generates, for every control method and every block-type method, a valid
// request and one malformed request per way the input schema and validation
// notes allow one (missing required fields, wrong types, nulls, bad enums,
// out-of-range numbers, unknown keys, targets that don't exist, wrong-kind
// and malformed IDs), sends them over rex.control.v1 on both servers'
// sockets against an identical fixture, and diffs the responses and the
// events they produced after normalizing IDs, timestamps, pids, paths,
// hashes and versions. Every difference is reported; a short allowlist of
// genuinely unmatched features (see allowlist.json) is skipped.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/lockwo/openrex/tests/internal/rexnorm"
)

type outcome struct {
	Case     string `json:"case"`
	Ref, Ore string
	Same     bool
	Allow    string
}
type sideRun struct {
	frame        json.RawMessage
	payload, err json.RawMessage
	events       []json.RawMessage
	peerEvents   []json.RawMessage
}

func runCase(s *side, k kase) (r sideRun) {
	// Let events from the previous case (or a rebuild) settle so they don't
	// leak into this one.
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		time.Sleep(60 * time.Millisecond)
		if len(s.actor.drain())+len(s.peer.drain()) == 0 || time.Now().After(deadline) {
			break
		}
	}
	for _, st := range k.Setup {
		s.actor.call(st.Method, s.expand(st.Payload))
	}
	m := s.actor.call(k.Method, s.expand(k.Payload))
	time.Sleep(120 * time.Millisecond)
	for _, st := range k.After {
		s.actor.call(st.Method, s.expand(st.Payload))
		time.Sleep(30 * time.Millisecond)
	}
	r.payload, r.err, r.frame = m.Payload, m.Error, m.raw
	r.events = s.actor.drain()
	r.peerEvents = s.peer.drain()
	return r
}

func canonical(n *rexnorm.Normalizer, r sideRun) string {
	var sb strings.Builder
	if len(r.frame) > 0 {
		sb.Write(n.Raw(r.frame))
		sb.WriteByte('\n')
	} else if len(r.err) > 0 {
		var e struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			Status  int    `json:"status"`
		}
		_ = json.Unmarshal(r.err, &e)
		fmt.Fprintf(&sb, "error status=%d code=%s message=%s\n", e.Status, e.Code, n.Str("message", e.Message))
	} else {
		sb.WriteString("result ")
		sb.Write(n.Raw(r.payload))
		sb.WriteByte('\n')
	}
	for _, e := range settleFirstProcess(r.events) {
		sb.WriteString("event ")
		sb.Write(n.Raw(e))
		sb.WriteByte('\n')
	}
	for _, e := range r.peerEvents {
		sb.WriteString("peer-event ")
		sb.Write(n.Raw(e))
		sb.WriteByte('\n')
	}
	return sb.String()
}

// settleFirstProcess moves the first process_changed of each block created
// in the case to the end of the events. Rex sends it before or after the
// block's creation events from run to run (in 30 runs of session.new_window
// on Rex, most sent it first and some last), so only its content is
// compared, not its place.
func settleFirstProcess(events []json.RawMessage) []json.RawMessage {
	type inner struct {
		Type    string `json:"type"`
		Payload struct {
			BlockID string `json:"block_id"`
			Name    string `json:"name"`
		} `json:"payload"`
	}
	var parsed []inner
	created := map[string]bool{}
	for _, e := range events {
		var v struct {
			Payload struct {
				Type    string `json:"type"`
				Payload struct {
					Event inner `json:"event"`
				} `json:"payload"`
			} `json:"payload"`
		}
		_ = json.Unmarshal(e, &v)
		in := v.Payload.Payload.Event
		if v.Payload.Type != "session_event" {
			in = inner{}
		}
		parsed = append(parsed, in)
		if in.Type == "block_created" {
			created[in.Payload.BlockID] = true
		}
	}
	moved := map[string]bool{}
	var kept, last []json.RawMessage
	for i, e := range events {
		in := parsed[i]
		if in.Type == "block_event" && in.Payload.Name == "process_changed" && created[in.Payload.BlockID] && !moved[in.Payload.BlockID] {
			moved[in.Payload.BlockID] = true
			last = append(last, e)
			continue
		}
		kept = append(kept, e)
	}
	return append(kept, last...)
}

func fingerprint(s *side, n *rexnorm.Normalizer) string {
	var sb strings.Builder
	for _, m := range []string{"session.list", "hosts.list", "client.list", "server.status"} {
		r := s.actor.call(m, object{})
		if len(r.Error) > 0 {
			sb.WriteString("DEAD")
			return sb.String()
		}
		sb.Write(n.Raw(r.Payload))
		sb.WriteByte('\n')
	}
	// The full topology of both sessions: blocks, windows, layers, focus,
	// owners and revisions.
	for _, sid := range []string{s.ids["$session"], s.ids["$other_session"]} {
		r := s.actor.call("session.view", object{"session_id": sid})
		sb.Write(n.Raw(r.Payload))
		sb.Write(r.Error)
		sb.WriteByte('\n')
	}
	s.actor.drain()
	s.peer.drain()
	return sb.String()
}

func main() {
	ref := flag.String("reference", "", "path to the reference Rex CLI")
	ore := flag.String("openrex", "", "path to the OpenRex binary")
	methodsFile := flag.String("methods", "", "the reference server's /api/help document")
	allowFile := flag.String("allowlist", "tests/audit/allowlist.json", "known unmatched features")
	filter := flag.String("filter", "", "run only cases whose ID matches this regexp")
	dir := flag.String("dir", "", "work directory; a temporary one is created and removed when empty")
	verbose := flag.Bool("v", false, "print every case, not only differences")
	flag.IntVar(&helloRevision, "revision", 31, "the api_revision every connection says hello with")
	handshakeOnly := flag.Bool("handshake", false, "compare only how each server answers hellos, valid and malformed")
	flag.Parse()
	if *ref == "" || *ore == "" || *methodsFile == "" {
		fmt.Fprintln(os.Stderr, "audit: -reference, -openrex and -methods are required")
		os.Exit(2)
	}
	root := *dir
	if root == "" {
		var err error
		root, err = os.MkdirTemp("", "openrex-audit")
		if err != nil {
			panic(err)
		}
		defer os.RemoveAll(root)
	} else {
		os.MkdirAll(root, 0700)
	}
	methods, bms := loadDocs(*methodsFile)
	allow := loadAllowlist(*allowFile)
	cases, skipped := allCases(methods, bms)
	if *filter != "" {
		re := regexp.MustCompile(*filter)
		var keep []kase
		for _, k := range cases {
			if re.MatchString(k.ID) {
				keep = append(keep, k)
			}
		}
		cases = keep
	}
	// Both servers, side by side, each fully isolated.
	hostname, _ := os.Hostname()
	username := ""
	if u, err := user.Current(); err == nil {
		username = u.Username
	}
	sides := []*side{
		{binary: *ref, root: filepath.Join(root, "reference")},
		{binary: *ore, root: filepath.Join(root, "openrex"), candidate: true},
	}
	// os.Exit skips deferred calls, and the wrapper's trap ends this process
	// with a signal: stop both servers on every way out.
	quit := func(code int) {
		lifecycle.Lock() // never released: the process exits
		for _, s := range sides {
			s.stop()
		}
		os.Exit(code)
	}
	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		<-c
		quit(130)
	}()
	for _, s := range sides {
		if err := s.start(); err != nil {
			fmt.Fprintln(os.Stderr, "audit:", err)
			quit(1)
		}
	}
	defer func() {
		for _, s := range sides {
			s.stop()
		}
	}()
	if *handshakeOnly {
		diffs := handshakes(sides)
		fmt.Printf("\naudit: handshake, %d differences\n", diffs)
		if diffs > 0 {
			quit(1)
		}
		quit(0)
	}
	for _, s := range sides {
		if err := s.fixture(); err != nil {
			fmt.Fprintln(os.Stderr, "audit: fixture:", err)
			quit(1)
		}
	}
	baselines := []string{fingerprint(sides[0], rexnorm.New(nil, username, hostname)), fingerprint(sides[1], rexnorm.New(nil, username, hostname))}
	var results []outcome
	counts := map[string]int{}
	for i, k := range cases {
		if reason, blocked := allow[k.ID]; blocked {
			results = append(results, outcome{Case: k.ID, Same: true, Allow: reason})
			continue
		}
		if i > 0 && i%200 == 0 {
			fmt.Fprintf(os.Stderr, "audit: %d/%d cases\n", i, len(cases))
		}
		var runs [2]sideRun
		var norms [2]*rexnorm.Normalizer
		for si, s := range sides {
			// Servers put their own directory first on terminals' PATH.
			dir := filepath.Dir(s.binary)
			roots := []string{s.root}
			if real, err := filepath.EvalSymlinks(dir); err == nil && real != dir {
				roots = append(roots, real)
			}
			norms[si] = rexnorm.New(append(roots, dir), username, hostname)
			runs[si] = runSpecial(s, k)
		}
		a := canonical(norms[0], runs[0])
		b := canonical(norms[1], runs[1])
		same := a == b
		results = append(results, outcome{Case: k.ID, Ref: a, Ore: b, Same: same})
		family := strings.SplitN(k.ID, "/", 2)[0]
		if !same {
			counts[family]++
		}
		if *verbose || !same {
			fmt.Printf("=== %s %s\n", k.ID, describePayload(k.Payload))
			if !same {
				fmt.Printf("--- reference\n%s--- openrex\n%s", a, b)
			} else {
				fmt.Print(a)
			}
		}
		// Rebuild either side whose fixture drifted, so later cases run on the
		// same state on both servers.
		for si, s := range sides {
			dead := strings.Contains(string(runs[si].err), "audit_connection_closed") || k.Special == "server_stop"
			fp := fingerprint(s, rexnorm.New(nil, username, hostname))
			if dead || fp != baselines[si] {
				s.actor.close()
				s.peer.close()
				if dead {
					s.stop()
					if err := s.start(); err != nil {
						fmt.Fprintln(os.Stderr, "audit: restart:", err)
						quit(1)
					}
				}
				if err := s.fixture(); err != nil {
					fmt.Fprintln(os.Stderr, "audit: rebuild:", err)
					quit(1)
				}
				baselines[si] = fingerprint(s, rexnorm.New(nil, username, hostname))
			}
		}
	}
	// Report.
	var diffs, allowed, total int
	byFamily := map[string][]string{}
	for _, r := range results {
		total++
		if r.Allow != "" {
			allowed++
			continue
		}
		if !r.Same {
			diffs++
			fam := strings.SplitN(r.Case, "/", 2)[0]
			byFamily[fam] = append(byFamily[fam], r.Case)
		}
	}
	fmt.Printf("\naudit: %d cases, %d differences, %d allowlisted\n", total, diffs, allowed)
	if len(skipped) > 0 {
		fmt.Printf("audit: not generated: %s\n", strings.Join(skipped, ", "))
	}
	fams := []string{}
	for f := range byFamily {
		fams = append(fams, f)
	}
	sort.Strings(fams)
	for _, f := range fams {
		fmt.Printf("  %s: %d (%s)\n", f, len(byFamily[f]), strings.Join(byFamily[f], ", "))
	}
	if b, err := json.MarshalIndent(results, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(root, "results.json"), b, 0600)
	}
	if diffs > 0 {
		quit(1)
	}
}

func runSpecial(s *side, k kase) sideRun {
	switch k.Special {
	case "client.reply":
		// The peer asks the actor to perform something; the actor answers with
		// client.reply, then the peer's client.perform resolves.
		s.actor.drain()
		s.peer.drain()
		done := make(chan message, 1)
		go func() {
			done <- s.peer.call("client.perform", object{"client_id": s.actor.id, "action": "pane.zoom", "origin": "cli", "timeout_ms": 2000})
		}()
		var callID string
		deadline := time.Now().Add(2 * time.Second)
		for callID == "" && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
			for _, e := range s.actor.drain() {
				var ev struct {
					Type    string `json:"type"`
					Payload struct {
						CallID string `json:"call_id"`
					} `json:"payload"`
				}
				if json.Unmarshal(e, &ev) == nil && ev.Type == "client_perform_requested" {
					callID = ev.Payload.CallID
				}
			}
		}
		r := s.actor.call("client.reply", object{"call_id": callID, "result": object{"zoomed": true}})
		perf := <-done
		time.Sleep(60 * time.Millisecond)
		return sideRun{payload: joinPayloads(r.Payload, perf.Payload), err: firstErr(r, perf), events: s.actor.drain(), peerEvents: s.peer.drain()}
	case "undo_close":
		s.actor.drain()
		s.peer.drain()
		s.actor.call("block.close", object{"session_id": s.ids["$session"], "block_id": s.ids["$other_block"], "undoable": true})
		m := s.actor.call("client.undo_close", object{})
		time.Sleep(120 * time.Millisecond)
		return sideRun{payload: m.Payload, err: m.Error, events: s.actor.drain(), peerEvents: s.peer.drain()}
	case "hosts_remove":
		s.actor.drain()
		s.peer.drain()
		s.actor.call("hosts.put", object{"host": s.expand(object{"id": "host:0199abcd-1234-7abc-8def-0123456789ab", "label": "studio", "endpoints": []any{"studio.tail1234.ts.net"}, "added_from": "laptop"})})
		m := s.actor.call("hosts.remove", object{"id": "host:0199abcd-1234-7abc-8def-0123456789ab"})
		time.Sleep(120 * time.Millisecond)
		return sideRun{payload: m.Payload, err: m.Error, events: s.actor.drain(), peerEvents: s.peer.drain()}
	case "server_stop":
		s.actor.drain()
		s.peer.drain()
		for _, sid := range []string{s.ids["$session"], s.ids["$other_session"]} {
			s.actor.call("session.destroy", object{"session_id": sid})
		}
		m := s.actor.call("server.stop", object{})
		time.Sleep(300 * time.Millisecond)
		return sideRun{payload: m.Payload, err: m.Error, events: s.actor.drain(), peerEvents: s.peer.drain()}
	case "close_detached":
		s.actor.drain()
		s.peer.drain()
		nb := s.actor.call("session.new_block", object{"session_id": s.ids["$session"], "flavor": "com.superlogical.onboarding.onboarding", "label": "detached"})
		var v struct {
			Block string `json:"block_id"`
		}
		_ = json.Unmarshal(nb.Payload, &v)
		m := s.actor.call("block.close", object{"session_id": s.ids["$session"], "block_id": v.Block})
		time.Sleep(120 * time.Millisecond)
		return sideRun{payload: m.Payload, err: m.Error, events: s.actor.drain(), peerEvents: s.peer.drain()}
	case "idempotency":
		s.actor.drain()
		s.peer.drain()
		p := object{"label": "idem", "idempotency_key": "audit-idem-key", "initial_windows": []any{object{"layout": catLayout()}}}
		a := s.actor.call("session.create", p)
		b := s.actor.call("session.create", p)
		time.Sleep(120 * time.Millisecond)
		return sideRun{payload: joinPayloads(a.Payload, b.Payload), err: firstErr(a, b), events: s.actor.drain(), peerEvents: s.peer.drain()}
	}
	return runCase(s, k)
}
func joinPayloads(a, b json.RawMessage) json.RawMessage {
	if len(b) == 0 {
		return a
	}
	return json.RawMessage("[" + string(a) + "," + string(b) + "]")
}
func firstErr(a, b message) json.RawMessage {
	if len(a.Error) > 0 {
		return a.Error
	}
	return b.Error
}

func loadAllowlist(path string) map[string]string {
	m := map[string]string{}
	b, err := os.ReadFile(path)
	if err != nil {
		return m
	}
	var entries []struct {
		Case   string `json:"case"`
		Reason string `json:"reason"`
	}
	if json.Unmarshal(b, &entries) != nil {
		return m
	}
	for _, e := range entries {
		m[e.Case] = e.Reason
	}
	return m
}
