package cli

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

// namedSession is a session as session.list names it.
type namedSession struct {
	ID    string `json:"session_id"`
	Label string `json:"label"`
}

type target struct {
	Kind    string `json:"kind"`
	Session string `json:"session_id"`
	Window  string `json:"window_id"`
	Block   string `json:"block_id"`
	Label   string `json:"label"`
	Ordinal int    `json:"ordinal"`
	Where   string `json:"where"`
	Client  string `json:"client_id"`
}

func (t target) id() string {
	switch t.Kind {
	case "session":
		return t.Session
	case "window":
		return t.Window
	case "client":
		return t.Client
	}
	return t.Block
}

type resolution struct {
	Query      string   `json:"query"`
	Status     string   `json:"status"`
	Target     *target  `json:"target"`
	Reason     string   `json:"reason"`
	Candidates []target `json:"candidates"`
}

// contextID is the block or session the terminal this command runs in
// belongs to, from its variables.
func contextID(level string) string {
	upper := strings.ToUpper(level)
	for _, k := range []string{"OPENREX_" + upper + "_ID", "OPENREX_" + upper, "REX_" + upper} {
		if id := os.Getenv(k); id != "" {
			return id
		}
	}
	return ""
}

func rexContext() map[string]string {
	ctx := map[string]string{}
	if id := contextID("block"); id != "" {
		ctx["block_id"] = id
	}
	if id := contextID("session"); id != "" {
		ctx["session_id"] = id
	}
	return ctx
}

func (c *client) resolveAll(ctx context.Context, kinds []string, queries []string, session, window string) ([]resolution, error) {
	p := map[string]any{"kinds": kinds, "queries": queries}
	scope := map[string]string{}
	if session != "" {
		scope["session"] = session
	}
	if window != "" {
		scope["window"] = window
	}
	if len(scope) > 0 {
		p["scope"] = scope
	}
	if rc := rexContext(); len(rc) > 0 {
		p["context"] = rc
	}
	var response struct {
		Results []resolution `json:"results"`
	}
	if err := c.rpc(ctx, "target.resolve", p, &response); err != nil {
		return nil, err
	}
	if len(response.Results) != len(queries) {
		return nil, fail(4, "invalid target.resolve result count")
	}
	return response.Results, nil
}

// resolve returns one target per query, or the first failure as Rex reports it.
func (c *client) resolve(ctx context.Context, kinds []string, queries []string, session, window string) ([]target, error) {
	results, err := c.resolveAll(ctx, kinds, queries, session, window)
	if err != nil {
		return nil, err
	}
	targets := make([]target, len(results))
	for i, r := range results {
		if r.Status != "resolved" || r.Target == nil {
			return nil, targetError(kinds, queries[i], r)
		}
		targets[i] = *r.Target
	}
	return targets, nil
}

func (c *client) resolveOne(ctx context.Context, kind, query, session, window string) (target, error) {
	t, err := c.resolve(ctx, []string{kind}, []string{query}, session, window)
	if err != nil {
		return target{}, err
	}
	return t[0], nil
}

func queryName(q string) string {
	if strings.TrimSpace(q) == "" {
		return "default"
	}
	return strconv.Quote(q)
}

func targetError(kinds []string, query string, r resolution) error {
	var b strings.Builder
	list := strings.Join(kinds, " or ")
	if len(kinds) > 2 {
		list = strings.Join(kinds[:len(kinds)-1], ", ") + ", or " + kinds[len(kinds)-1]
	}
	b.WriteString(list + " target " + queryName(query))
	if r.Status == "ambiguous" {
		b.WriteString(" is ambiguous")
	} else {
		b.WriteString(" not found")
	}
	if r.Reason != "" {
		b.WriteString(": " + r.Reason)
	}
	if r.Status == "ambiguous" {
		b.WriteString(candidateList(r.Candidates))
	}
	return fail(3, "%s", b.String())
}

func candidateList(candidates []target) string {
	labelWidth, idWidth := 0, 0
	for _, t := range candidates {
		labelWidth = max(labelWidth, utf8.RuneCountInString(t.Label))
		idWidth = max(idWidth, utf8.RuneCountInString(shortID(t.id())))
	}
	var b strings.Builder
	for _, t := range candidates {
		line := "  " + t.Label + strings.Repeat(" ", labelWidth-utf8.RuneCountInString(t.Label)+2) + "…" + shortID(t.id())
		if t.Where != "" {
			line += strings.Repeat(" ", idWidth-utf8.RuneCountInString(shortID(t.id()))+2) + t.Where
		}
		b.WriteString("\n" + strings.TrimRight(line, " "))
	}
	return b.String()
}

// encodeJSON writes indented JSON as the Rex CLI does.
func encodeJSON(out interface{ Write([]byte) (int, error) }, v any) error {
	e := json.NewEncoder(out)
	e.SetIndent("", "  ")
	return e.Encode(v)
}

// spliceObject adds "key":value members before and after those of a JSON
// object returned by the server, preserving the server's field order.
func spliceObject(raw json.RawMessage, before, after []string) (json.RawMessage, error) {
	s := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(s, "{") || !strings.HasSuffix(s, "}") {
		return nil, fail(4, "invalid server response: expected an object")
	}
	members := append([]string{}, before...)
	if inner := strings.TrimSpace(s[1 : len(s)-1]); inner != "" {
		members = append(members, inner)
	}
	members = append(members, after...)
	return json.RawMessage("{" + strings.Join(members, ",") + "}"), nil
}

func member(key string, value any) string {
	k, _ := json.Marshal(key)
	v, _ := json.Marshal(value)
	return string(k) + ":" + string(v)
}
