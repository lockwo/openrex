// Command rexapp is a scripted Rex app client for tests, and the two ends
// of a forwarded connection: -echo ADDR serves an echo with an "echo:"
// prefix on a TCP address or Unix socket and prints where it listens, and
// -dial ADDR -send TEXT writes TEXT, ends its output and prints the reply.
// -proxy ADDR -to TARGET relays every connection to ADDR on to TARGET,
// prints where it listens, and cuts every relayed connection when it gets
// SIGUSR1, as a dropped network would.
//
// As an app client it connects to a Rex control socket, prints every
// client_perform_requested event it receives as one JSON line on stdout, and
// answers it with a null result, or with -refuse, with a refused error. With
// -own it attaches a session and takes its blocks first, and with -requests
// then sends each stdin line, METHOD JSON, as a request and prints the reply
// and every event; a line "sleep DURATION" waits instead. With -download it
// downloads a file from the default block, as Rex.app opens a file link from
// a terminal on another computer, prints it and exits. With -upload it
// drops files on the default block, as a user drops them on a terminal:
// NAME=TEXT pairs separated by commas, one batch when there are several.
// With -stream it takes the default block and reads its terminal data
// stream, as Rex.app shows a terminal, without ever answering it: it prints
// "streaming" once the first output arrives. With -create OPTIONS it makes
// a session as Rex.app does: it bootstraps, creates the session with one
// terminal of those creator options, prints the reply, then attaches the
// session and takes its block. -revision names the API revision its hello
// asks for.
//
// With -wrap it runs its other arguments as a program and waits for it, as
// sudo or cargo runs one: a copy named like such a wrapper stands in for it.
//
//	rexapp -socket PATH [-label LABEL] [-revision N] [-refuse] [-own SESSION | -download PATH | -upload NAME=TEXT,... | -stream | -create OPTIONS]
//	rexapp -echo ADDR
//	rexapp -dial ADDR -send TEXT
//	rexapp -proxy ADDR -to TARGET
//	rexapp -wrap PROGRAM [ARG...]
package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

type obj = map[string]any

func main() {
	socket := flag.String("socket", "", "the Rex control socket")
	label := flag.String("label", "scripted", "the app's label")
	refuse := flag.Bool("refuse", false, "refuse every request")
	own := flag.String("own", "", "attach this session and take its blocks")
	download := flag.String("download", "", "download this file from the default block and print it")
	requests := flag.Bool("requests", false, "with -own, send each stdin line, METHOD JSON, as a request and print the reply")
	upload := flag.String("upload", "", "drop NAME=TEXT files, separated by commas, on the default block")
	stream := flag.Bool("stream", false, "read the default block's terminal data stream")
	create := flag.String("create", "", "create a session whose terminal has these creator options, as Rex.app does, and take it")
	revision := flag.Int("revision", 31, "the API revision the hello asks for")
	echoAddr := flag.String("echo", "", "serve an echo on ADDR")
	dialAddr := flag.String("dial", "", "send -send to ADDR and print the reply")
	text := flag.String("send", "", "what -dial sends")
	proxyAddr := flag.String("proxy", "", "relay connections to ADDR on to -to")
	to := flag.String("to", "", "where -proxy relays to")
	wrap := flag.Bool("wrap", false, "run the other arguments as a program and wait for it")
	flag.Parse()
	switch {
	case *wrap:
		c := exec.Command(flag.Arg(0), flag.Args()[1:]...)
		c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := c.Run(); err != nil {
			os.Exit(1)
		}
		return
	case *echoAddr != "":
		echo(*echoAddr)
		return
	case *dialAddr != "":
		os.Exit(dial(*dialAddr, *text))
	case *proxyAddr != "":
		proxy(*proxyAddr, *to)
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", *socket)
	}}
	hc := &http.Client{Transport: tr}
	c, _, err := websocket.Dial(ctx, "ws://rex/api/control", &websocket.DialOptions{HTTPClient: hc, Subprotocols: []string{"rex.control.v1"}})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer c.CloseNow()
	c.SetReadLimit(1 << 22)
	hello := obj{"type": "hello", "api_revision": *revision, "client": obj{"kind": "app", "platform": "web", "name": "rexapp", "version": "1", "label": *label}}
	if err := wsjson.Write(ctx, c, hello); err != nil {
		os.Exit(1)
	}
	var welcome obj
	if err := wsjson.Read(ctx, c, &welcome); err != nil {
		os.Exit(1)
	}

	var mu sync.Mutex
	seq := 0
	pending := map[string]chan json.RawMessage{}
	send := func(method string, payload obj) json.RawMessage {
		mu.Lock()
		seq++
		id := fmt.Sprintf("app-%d", seq)
		ch := make(chan json.RawMessage, 1)
		pending[id] = ch
		mu.Unlock()
		_ = wsjson.Write(ctx, c, obj{"type": "request", "id": id, "method": method, "payload": payload})
		select {
		case v := <-ch:
			return v
		case <-ctx.Done():
			return nil
		}
	}
	switch {
	case *own != "":
		go func() {
			send("session.attach", obj{"session_id": *own})
			send("session.own_block", obj{"session_id": *own})
			fmt.Println("owned")
			if !*requests {
				return
			}
			// Then each stdin line is a request: METHOD JSON-PAYLOAD.
			sc := bufio.NewScanner(os.Stdin)
			for sc.Scan() {
				method, payload, _ := strings.Cut(sc.Text(), " ")
				if method == "sleep" {
					d, _ := time.ParseDuration(payload)
					time.Sleep(d)
					continue
				}
				var p obj
				if json.Unmarshal([]byte(payload), &p) != nil {
					p = obj{}
				}
				fmt.Printf("%s %s\n", method, send(method, p))
			}
			os.Exit(0)
		}()
	case *create != "":
		go func() {
			var opts any
			if json.Unmarshal([]byte(*create), &opts) != nil {
				fmt.Println("the creator options are not JSON")
				os.Exit(1)
			}
			send("session.bootstrap", obj{"event_scope": "session"})
			reply := send("session.create", obj{"label": *label, "initial_windows": []any{obj{"window_label": "", "layout": obj{"block": obj{"flavor": "com.superlogical.terminal.shell", "label": "", "options": opts}}}}})
			fmt.Printf("created %s\n", reply)
			var r struct {
				Session string `json:"session_id"`
			}
			if json.Unmarshal(reply, &r) != nil || r.Session == "" {
				os.Exit(0)
			}
			send("session.attach", obj{"session_id": r.Session})
			send("session.own_block", obj{"session_id": r.Session})
			fmt.Println("owned")
		}()
	case *download != "":
		// As Rex.app opens a file link from a remote terminal: download_begin
		// on the default block, then the file's bytes on a data stream.
		go func() {
			var res struct {
				Results []struct {
					Target struct {
						Session string `json:"session_id"`
						Block   string `json:"block_id"`
					} `json:"target"`
				} `json:"results"`
			}
			_ = json.Unmarshal(send("target.resolve", obj{"kinds": []string{"block"}, "queries": []string{""}}), &res)
			if len(res.Results) != 1 {
				fmt.Println("no default block")
				os.Exit(1)
			}
			t := res.Results[0].Target
			send("session.attach", obj{"session_id": t.Session})
			raw := send("com.superlogical.terminal.download_begin", obj{"session_id": t.Session, "block_id": t.Block, "args": obj{"ref": "download:3f0e4a8e-7b7a-4c55-9a4c-1d1d1d1d1d1d", "path": *download}})
			var begun struct {
				Ticket  string `json:"ticket"`
				Name    string `json:"name"`
				Size    int    `json:"size"`
				Message string `json:"message"`
			}
			_ = json.Unmarshal(raw, &begun)
			if begun.Ticket == "" {
				fmt.Printf("refused %s\n", begun.Message)
				os.Exit(0)
			}
			fmt.Printf("downloading %s %d\n", begun.Name, begun.Size)
			body, end := fetch(ctx, hc, begun.Ticket)
			fmt.Printf("downloaded %q, stream ended %s\n", body, end)
			os.Exit(0)
		}()
	case *stream:
		go func() {
			var res struct {
				Results []struct {
					Target struct {
						Session string `json:"session_id"`
					} `json:"target"`
				} `json:"results"`
			}
			_ = json.Unmarshal(send("target.resolve", obj{"kinds": []string{"block"}, "queries": []string{""}}), &res)
			if len(res.Results) != 1 {
				fmt.Println("no default block")
				os.Exit(1)
			}
			var boot struct {
				Tickets []struct {
					Ticket string `json:"ticket"`
				} `json:"data_tickets"`
			}
			_ = json.Unmarshal(send("session.bootstrap", obj{"event_scope": "session", "preferred_session_id": res.Results[0].Target.Session,
				"data_tickets": []any{obj{"creator_name": "com.superlogical.terminal", "data_ref_id": "terminal", "subprotocol": "rex.data.terminal.v1"}}}), &boot)
			if len(boot.Tickets) != 1 {
				fmt.Println("no data ticket")
				os.Exit(1)
			}
			send("session.own_block", obj{"session_id": res.Results[0].Target.Session})
			os.Exit(watch(ctx, hc, boot.Tickets[0].Ticket))
		}()
	case *upload != "":
		// As Rex.app uploads files dropped on a terminal: upload_begin for
		// each file of the batch, then its bytes on a data stream.
		go func() {
			var res struct {
				Results []struct {
					Target struct {
						Session string `json:"session_id"`
						Block   string `json:"block_id"`
					} `json:"target"`
				} `json:"results"`
			}
			_ = json.Unmarshal(send("target.resolve", obj{"kinds": []string{"block"}, "queries": []string{""}}), &res)
			if len(res.Results) != 1 {
				fmt.Println("no default block")
				os.Exit(1)
			}
			t := res.Results[0].Target
			send("session.attach", obj{"session_id": t.Session})
			files := strings.Split(*upload, ",")
			for i, f := range files {
				name, body, _ := strings.Cut(f, "=")
				args := obj{"ref": fmt.Sprintf("upload:6b1d3c2a-8f4e-4a7b-9c0d-%012x", i+1), "name": name, "size": len(body)}
				if len(files) > 1 {
					args["batch"], args["index"], args["count"] = "drop-1", i, len(files)
				}
				raw := send("com.superlogical.terminal.upload_begin", obj{"session_id": t.Session, "block_id": t.Block, "args": args})
				var begun struct {
					Ticket  string `json:"ticket"`
					Message string `json:"message"`
				}
				_ = json.Unmarshal(raw, &begun)
				if begun.Ticket == "" {
					fmt.Printf("refused %s\n", begun.Message)
					os.Exit(0)
				}
				fmt.Printf("uploaded %s, stream ended %s\n", name, push(ctx, hc, begun.Ticket, []byte(body)))
			}
			os.Exit(0)
		}()
	default:
		fmt.Println("ready")
	}
	for {
		var m struct {
			Type    string          `json:"type"`
			ID      string          `json:"id"`
			Payload json.RawMessage `json:"payload"`
			Error   json.RawMessage `json:"error"`
		}
		if err := wsjson.Read(ctx, c, &m); err != nil {
			return
		}
		switch m.Type {
		case "response":
			mu.Lock()
			ch := pending[m.ID]
			delete(pending, m.ID)
			mu.Unlock()
			if ch != nil {
				v := m.Payload
				if len(m.Error) > 0 {
					v = m.Error
				}
				ch <- v
			}
		case "event":
			if *requests {
				fmt.Printf("event %s\n", m.Payload)
				continue
			}
			var ev struct {
				Type    string `json:"type"`
				Payload struct {
					CallID  string          `json:"call_id"`
					Action  string          `json:"action"`
					Args    json.RawMessage `json:"args"`
					Origin  string          `json:"origin"`
					Session string          `json:"session_id"`
					Block   string          `json:"block_id"`
				} `json:"payload"`
			}
			if json.Unmarshal(m.Payload, &ev) != nil || ev.Type != "client_perform_requested" {
				continue
			}
			p := ev.Payload
			line, _ := json.Marshal(obj{"action": p.Action, "args": p.Args, "origin": p.Origin})
			fmt.Println(string(line))
			go func() {
				reply := obj{"call_id": p.CallID, "result": nil}
				if *refuse {
					reply = obj{"call_id": p.CallID, "error": obj{"code": "refused", "message": "the person declined to open it"}}
				}
				send("client.reply", reply)
			}()
		}
	}
}

func network(addr string) string {
	if strings.Contains(addr, "/") {
		return "unix"
	}
	return "tcp"
}

func echo(addr string) {
	if network(addr) == "unix" {
		os.Remove(addr)
	}
	l, err := net.Listen(network(addr), addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(l.Addr().String())
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_, _ = c.Write([]byte("echo:"))
			_, _ = io.Copy(c, c)
		}()
	}
}

func dial(addr, text string) int {
	c, err := net.DialTimeout(network(addr), addr, 5*time.Second)
	if err != nil {
		fmt.Println("dial failed")
		return 1
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = c.Write([]byte(text))
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	b, _ := io.ReadAll(c)
	fmt.Printf("reply %q\n", b)
	return 0
}

// watch reads a terminal's rex.data.terminal.v1 stream until it ends.
func watch(ctx context.Context, hc *http.Client, ticket string) int {
	key, err := base64.RawURLEncoding.DecodeString(ticket)
	if err != nil {
		return 1
	}
	c, _, err := websocket.Dial(ctx, "ws://rex/api/data", &websocket.DialOptions{HTTPClient: hc, Subprotocols: []string{"rex.data.terminal.v1"}})
	if err != nil {
		fmt.Println("data stream refused")
		return 1
	}
	defer c.CloseNow()
	c.SetReadLimit(1 << 24)
	if c.Write(ctx, websocket.MessageBinary, append([]byte{1}, key...)) != nil {
		return 1
	}
	if _, b, err := c.Read(ctx); err != nil || len(b) == 0 || b[0] != 0x81 {
		fmt.Println("data stream refused")
		return 1
	}
	first := true
	for {
		if _, _, err := c.Read(ctx); err != nil {
			return 0
		}
		if first {
			first = false
			fmt.Println("streaming")
		}
	}
}

// push sends an upload's bytes on its rex.data.bytes.v1 stream.
func push(ctx context.Context, hc *http.Client, ticket string, body []byte) string {
	key, err := base64.RawURLEncoding.DecodeString(ticket)
	if err != nil {
		return "with a malformed ticket"
	}
	c, _, err := websocket.Dial(ctx, "ws://rex/api/data", &websocket.DialOptions{HTTPClient: hc, Subprotocols: []string{"rex.data.bytes.v1"}})
	if err != nil {
		return "before it began"
	}
	defer c.CloseNow()
	if c.Write(ctx, websocket.MessageBinary, append([]byte{1}, key...)) != nil {
		return "before its hello"
	}
	if _, b, err := c.Read(ctx); err != nil || len(b) == 0 || b[0] != 0x81 {
		return "refused"
	}
	go func() {
		if len(body) > 0 {
			_ = c.Write(ctx, websocket.MessageBinary, body)
		}
		_ = c.Write(ctx, websocket.MessageBinary, []byte{})
	}()
	for {
		if _, _, err := c.Read(ctx); err != nil {
			return fmt.Sprintf("with status %d", websocket.CloseStatus(err))
		}
	}
}

// fetch reads a download's rex.data.bytes.v1 stream to its end.
func fetch(ctx context.Context, hc *http.Client, ticket string) ([]byte, string) {
	key, err := base64.RawURLEncoding.DecodeString(ticket)
	if err != nil {
		return nil, "with a malformed ticket"
	}
	c, _, err := websocket.Dial(ctx, "ws://rex/api/data", &websocket.DialOptions{HTTPClient: hc, Subprotocols: []string{"rex.data.bytes.v1"}})
	if err != nil {
		return nil, "before it began"
	}
	defer c.CloseNow()
	if c.Write(ctx, websocket.MessageBinary, append([]byte{1}, key...)) != nil {
		return nil, "before its hello"
	}
	if _, b, err := c.Read(ctx); err != nil || len(b) == 0 || b[0] != 0x81 {
		return nil, "refused"
	}
	var body []byte
	for {
		_, b, err := c.Read(ctx)
		if err != nil {
			return body, fmt.Sprintf("early: %v", err)
		}
		if len(b) == 0 {
			break
		}
		body = append(body, b...)
	}
	_ = c.Write(ctx, websocket.MessageBinary, []byte{})
	for {
		if _, _, err := c.Read(ctx); err != nil {
			return body, fmt.Sprintf("with status %d", websocket.CloseStatus(err))
		}
	}
}
