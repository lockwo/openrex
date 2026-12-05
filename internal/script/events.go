package script

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/lockwo/openrex/internal/clicolor"
)

// RunEvents streams server events as Rex's events command does: every
// session's state, one session's events with --session, or everything with
// --all, as the server sends them.
func RunEvents(args []string, out, stderr io.Writer) int {
	flags := flag.NewFlagSet("openrex events", flag.ContinueOnError)
	flags.SetOutput(stderr)
	session := flags.String("s", "", "session ID or label")
	flags.StringVar(session, "session", "", "session ID or label")
	js := flags.Bool("json", false, "write one JSON event per line")
	all := flags.Bool("all", false, "follow every server event, including clients joining, leaving, and changing")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		return 2
	}
	c := newClient()
	c.limited = true
	defer c.close()
	if err := c.connect(); err != nil {
		clicolor.Error(stderr, err)
		return 4
	}
	if *session != "" {
		t, err := c.resolve("session", *session, "")
		if err != nil {
			clicolor.Error(stderr, "subscribing to events: "+err.Error())
			return exitCode(err)
		}
		if _, err := c.call("session.attach", object{"session_id": t["session_id"]}); err != nil {
			clicolor.Error(stderr, err)
			return exitCode(err)
		}
	} else {
		scope := "session"
		if *all {
			scope = "all"
		}
		if _, err := c.call("session.attach_all", object{"event_scope": scope}); err != nil {
			clicolor.Error(stderr, err)
			return exitCode(err)
		}
	}
	// Like Rex's, events ends on a signal with its connection closed.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	for {
		var raw json.RawMessage
		var ok bool
		select {
		case <-ctx.Done():
			clicolor.Error(stderr, "interrupted")
			return 130
		case raw, ok = <-c.conn.Events:
		}
		if !ok {
			break
		}
		var err error
		if *js {
			_, err = fmt.Fprintf(out, "%s\n", raw)
		} else {
			_, err = io.WriteString(out, eventLine(raw))
		}
		if err != nil {
			return 1
		}
	}
	clicolor.Error(stderr, c.conn.Lost())
	return 4
}

// eventLine is one event in the human-readable format: the time, the
// event's type, the session and what it concerns.
func eventLine(raw json.RawMessage) string {
	n, err := unpack(raw)
	if err != nil {
		return ""
	}
	typ, _ := n.value["type"].(string)
	if typ == "block_event" {
		typ = n.topic
	}
	session := ""
	if n.session != "" {
		session = "…" + short(n.session)
	}
	var detail []string
	if n.block != "" {
		detail = append(detail, "block …"+short(n.block))
	}
	if p, ok := n.value["principal"].(object); ok {
		if d, _ := p["display"].(string); d != "" {
			detail = append(detail, d)
		}
	}
	if id, _ := n.value["client_id"].(string); id != "" {
		detail = append(detail, "client …"+short(id))
	}
	return fmt.Sprintf("%s  %-28s  %-24s  %s\n", time.Now().Format("15:04:05"), typ, session, strings.Join(detail, " "))
}

func short(id string) string {
	if len(id) > 6 {
		return id[len(id)-6:]
	}
	return id
}
