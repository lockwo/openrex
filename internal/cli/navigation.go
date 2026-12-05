package cli

import "context"

func stepMethod(command, word string) string {
	switch command {
	case "focus":
		switch word {
		case "left", "right", "up", "down":
			return "session.focus_direction"
		case "next":
			return "session.focus_next_pane"
		case "prev":
			return "session.focus_previous_pane"
		}
	case "window focus":
		switch word {
		case "next":
			return "session.focus_next_window"
		case "prev":
			return "session.focus_previous_window"
		}
	}
	return ""
}

// runFocus serves focus, window focus and block focus.
func runFocus(ctx context.Context, c *client, in *invocation) (int, error) {
	command := in.cmd.path
	word := optionalArg(in, 1)
	method := stepMethod(command, word)
	if in.on("wrap") && method == "" {
		if command == "window focus" {
			return 0, usage(in.cmd, "--wrap can only be used with next or prev")
		}
		return 0, usage(in.cmd, "--wrap can only be used with directions, next, or prev")
	}
	se, win := in.str("session"), in.str("window")
	if method != "" {
		if win != "" {
			return 0, usage(in.cmd, "--window cannot be used with directions, next, or prev")
		}
		t, err := c.resolveOne(ctx, "session", se, "", "")
		if err != nil {
			return 0, err
		}
		if err := c.attach(ctx, t.Session); err != nil {
			return 0, err
		}
		p := map[string]any{"session_id": t.Session}
		if in.on("wrap") {
			p["wrap"] = true
		}
		if method == "session.focus_direction" {
			p["direction"] = word
		}
		return 0, c.rpc(ctx, method, p, nil)
	}
	kinds := []string{"window"}
	switch {
	case command == "block focus" || win != "":
		kinds = []string{"block"}
	case command == "focus":
		kinds = []string{"block", "window"}
	}
	targets, err := c.resolve(ctx, kinds, []string{word}, se, win)
	if err != nil {
		return 0, err
	}
	t := targets[0]
	if err := c.attach(ctx, t.Session); err != nil {
		return 0, err
	}
	if t.Kind == "block" {
		return 0, c.rpc(ctx, "session.focus_block", map[string]string{"session_id": t.Session, "block_id": t.Block}, nil)
	}
	return 0, c.rpc(ctx, "session.focus_window", map[string]string{"session_id": t.Session, "window_id": t.Window}, nil)
}

func runWindowMove(ctx context.Context, c *client, in *invocation) (int, error) {
	if in.set["index"] && in.num("index") < 1 {
		return 0, usage(in.cmd, "--index must be a positive integer")
	}
	if in.on("focus") && !in.set["to"] {
		return 0, usage(in.cmd, "--focus needs --to: a move within a session keeps its active window")
	}
	t, err := c.resolveOne(ctx, "window", optionalArg(in, 1), in.str("session"), "")
	if err != nil {
		return 0, err
	}
	dest, method := t.Session, "session.move_window"
	p := map[string]any{"session_id": t.Session, "window_id": t.Window}
	if in.set["to"] {
		d, err := c.resolveOne(ctx, "session", in.str("to"), "", "")
		if err != nil {
			return 0, err
		}
		dest = d.Session
		if dest == t.Session {
			return 0, fail(1, "the window is already in that session; leave out --to to reorder it there")
		}
		method = "session.transfer_window"
		p["to_session_id"] = dest
		if in.on("focus") {
			p["focus"] = true
		}
	}
	anchor := ""
	if in.set["before"] || in.set["after"] {
		a, err := c.resolveOne(ctx, "window", in.str("before")+in.str("after"), dest, "")
		if err != nil {
			return 0, err
		}
		anchor = a.Window
	}
	if err := c.attach(ctx, t.Session); err != nil {
		return 0, err
	}
	if in.set["after"] || in.set["index"] {
		v, err := c.view(ctx, dest)
		if err != nil {
			return 0, err
		}
		index, after := in.num("index"), anchor
		anchor = ""
		for _, w := range v.Windows {
			if w.ID == t.Window {
				continue
			}
			if after != "" {
				if w.ID == after {
					index, after = 1, ""
				}
				continue
			}
			index--
			if index == 0 {
				anchor = w.ID
				break
			}
		}
		if after != "" {
			return 0, fail(3, "window target %s not found", queryName(in.str("after")))
		}
	}
	if anchor != "" {
		p["before_window_id"] = anchor
	}
	return 0, c.rpc(ctx, method, p, nil)
}
