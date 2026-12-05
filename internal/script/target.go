package script

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// targetError is a target that matched nothing or more than one thing,
// worded as Rex's CLI words it. It exits with status 3.
type targetError struct{ message string }

func (e *targetError) Error() string { return e.message }

func newTargetError(kind, query string, result object) error {
	name := "default"
	if strings.TrimSpace(query) != "" {
		name = strconv.Quote(query)
	}
	var b strings.Builder
	b.WriteString(kind + " target " + name)
	if result["status"] == "ambiguous" {
		b.WriteString(" is ambiguous")
	} else {
		b.WriteString(" not found")
	}
	if reason, _ := result["reason"].(string); reason != "" {
		b.WriteString(": " + reason)
	}
	if result["status"] == "ambiguous" {
		candidates, _ := result["candidates"].([]any)
		type row struct{ label, id, where string }
		rows := make([]row, 0, len(candidates))
		labelWidth, idWidth := 0, 0
		for _, c := range candidates {
			t, _ := c.(object)
			r := row{}
			r.label, _ = t["label"].(string)
			r.where, _ = t["where"].(string)
			key := "block_id"
			if k, _ := t["kind"].(string); k == "session" || k == "window" || k == "client" {
				key = k + "_id"
			}
			id, _ := t[key].(string)
			r.id = id[max(0, len(id)-6):]
			labelWidth = max(labelWidth, utf8.RuneCountInString(r.label))
			idWidth = max(idWidth, utf8.RuneCountInString(r.id))
			rows = append(rows, r)
		}
		for _, r := range rows {
			line := "  " + r.label + strings.Repeat(" ", labelWidth-utf8.RuneCountInString(r.label)+2) + "…" + r.id
			if r.where != "" {
				line += strings.Repeat(" ", idWidth-utf8.RuneCountInString(r.id)+2) + r.where
			}
			b.WriteString("\n" + strings.TrimRight(line, " "))
		}
	}
	return &targetError{b.String()}
}

func (c *client) resolve(kind, query, session string) (object, error) {
	req := object{"kinds": []string{kind}, "queries": []string{query}}
	if session != "" {
		req["scope"] = object{"session": session}
	}
	data, err := c.call("target.resolve", req)
	if err != nil {
		return nil, err
	}
	rows, ok := data["results"].([]any)
	if !ok || len(rows) != 1 {
		return nil, fmt.Errorf("invalid target.resolve response")
	}
	result, _ := rows[0].(object)
	target, _ := result["target"].(object)
	if result["status"] != "resolved" || target == nil {
		return nil, newTargetError(kind, query, result)
	}
	return target, nil
}

func (c *client) target(session, block string) error {
	if session != "" {
		r, err := c.resolve("session", session, "")
		if err != nil {
			return err
		}
		c.session, _ = r["session_id"].(string)
		c.block = ""
	}
	if block != "" {
		r, err := c.resolve("block", block, c.session)
		if err != nil {
			return err
		}
		c.session, _ = r["session_id"].(string)
		c.block, _ = r["block_id"].(string)
	}
	return nil
}
