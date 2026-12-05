//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"
)

// browserWorker is OpenRex's own web client, as web/src/app.js drives the
// server: each visit is a new tab, a new client ID that lists sessions,
// long-polls events, follows up to three terminals' output by offset,
// types, resizes and calls methods over /api/rpc, then closes. A closed tab
// says goodbye most of the time; the rest just stop, as a killed browser
// does, and the server lets their presence lapse.
func browserWorker(h *harness, rng *rand.Rand) {
	b := &browser{h: h, http: &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 8, IdleConnTimeout: 30 * time.Second}}}
	defer b.http.CloseIdleConnections()
	for sleep(h.ctx, between(rng, time.Second, 5*time.Second)) {
		b.visit(rng)
	}
}

type browser struct {
	h      *harness
	http   *http.Client
	client string
	sess   string
}

const browserInfo = `{"kind":"app","platform":"web","name":"OpenRex","version":"soak"}`

// api makes one request as the web client does, with its client headers,
// and decodes a JSON answer into out.
func (b *browser) api(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		j, _ := json.Marshal(body)
		rd = bytes.NewReader(j)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+b.h.httpAddr+"/api/"+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+b.h.token)
	req.Header.Set("OpenRex-Client", b.client)
	req.Header.Set("OpenRex-Client-Info", browserInfo)
	if b.sess != "" {
		req.Header.Set("OpenRex-Session", b.sess)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	start := time.Now()
	resp, err := b.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if ctx.Err() == nil {
		b.h.stats.call("http "+method+" "+routeOf(path), time.Since(start))
	}
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		code := "internal"
		switch resp.StatusCode {
		case 404:
			code = "not_found"
		case 409:
			code = "conflict"
		case 400:
			code = "bad_request"
		}
		return &apiError{Code: code, Message: fmt.Sprintf("%s %s: %d %s", method, routeOf(path), resp.StatusCode, e.Error)}
	}
	if out != nil && resp.StatusCode != http.StatusNoContent {
		return json.Unmarshal(data, out)
	}
	return nil
}

// routeOf names a REST path without its IDs and query, for the record.
func routeOf(path string) string {
	for i, c := range path {
		if c == '?' || c == ':' {
			return path[:i]
		}
	}
	return path
}

func (b *browser) visit(rng *rand.Rand) {
	h := b.h
	b.client = fmt.Sprintf("client:%08x-%04x-4%03x-8%03x-%012x", rng.Uint32(), rng.Uint32()&0xffff, rng.Uint32()&0xfff, rng.Uint32()&0xfff, rng.Uint64()&0xffffffffffff)
	b.sess = ""
	ctx, cancel := context.WithCancel(h.ctx)
	defer cancel()
	var list struct {
		Sessions []struct {
			ID      string `json:"session_id"`
			Windows []struct {
				Blocks []struct {
					ID string `json:"block_id"`
				} `json:"blocks"`
			} `json:"windows"`
		} `json:"sessions"`
	}
	if !h.check("browser", "sessions", b.api(ctx, "GET", "sessions", nil, &list)) || len(list.Sessions) == 0 {
		return
	}
	se := pick(rng, list.Sessions)
	b.sess = se.ID
	var blocks []string
	for _, w := range se.Windows {
		for _, bl := range w.Blocks {
			blocks = append(blocks, bl.ID)
		}
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Add(1)
	go func() {
		defer wg.Done()
		b.pollEvents(ctx)
	}()
	for _, i := range rng.Perm(len(blocks))[:min(len(blocks), 1+rng.IntN(3))] {
		id := blocks[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			b.follow(ctx, id)
		}()
	}
	end := time.Now().Add(between(rng, 5*time.Second, 30*time.Second))
	for time.Now().Before(end) && sleep(ctx, between(rng, 500*time.Millisecond, 3*time.Second)) && len(blocks) > 0 {
		bl := pick(rng, blocks)
		switch rng.IntN(5) {
		case 0:
			data := base64.StdEncoding.EncodeToString(fmt.Appendf(nil, "echo web %d\r", rng.IntN(1e6)))
			h.check("browser", "input", b.api(ctx, "POST", "blocks/"+bl+"/input", object{"data": data}, nil))
		case 1:
			h.check("browser", "resize", b.api(ctx, "POST", "blocks/"+bl+"/resize", object{"cols": 40 + rng.IntN(200), "rows": 10 + rng.IntN(60)}, nil))
		case 2:
			h.check("browser", "view", b.api(ctx, "POST", "rpc", object{"method": "session.view", "payload": object{"session_id": se.ID}}, nil))
		case 3:
			h.check("browser", "format", b.api(ctx, "POST", "rpc", object{"method": "block.method", "payload": object{"session_id": se.ID, "block_id": bl, "method": "format", "args": object{"format": "text", "max_bytes": 65536}}}, nil))
		default:
			h.check("browser", "sessions", b.api(ctx, "GET", "sessions", nil, nil))
		}
	}
	cancel()
	wg.Wait()
	if chance(rng, 0.7) {
		// A closing tab says goodbye without its client headers.
		c := b.client
		b.client, b.sess = "", ""
		h.check("browser", "goodbye", b.api(h.ctx, "DELETE", "clients/"+c, nil, nil))
	}
	h.stats.op("browser.visit")
}

// pollEvents long-polls the event log until the visit ends.
func (b *browser) pollEvents(ctx context.Context) {
	var cursor uint64
	for ctx.Err() == nil {
		var batch struct {
			Next uint64 `json:"next"`
		}
		err := b.api(ctx, "GET", fmt.Sprintf("events?after=%d&wait=1", cursor), nil, &batch)
		if ctx.Err() != nil {
			return
		}
		if !b.h.check("browser", "events", err) {
			sleep(ctx, time.Second)
			continue
		}
		cursor = batch.Next
	}
}

// follow reads a terminal's output by offset, waiting for more, until the
// visit ends, the terminal goes away, or its program has exited and all
// its output is read.
func (b *browser) follow(ctx context.Context, block string) {
	var offset int64
	for ctx.Err() == nil {
		var out struct {
			Next     int64 `json:"next"`
			ExitCode *int  `json:"exit_code"`
		}
		err := b.api(ctx, "GET", fmt.Sprintf("blocks/%s/output?offset=%d&wait=1", block, offset), nil, &out)
		if ctx.Err() != nil {
			return
		}
		var a *apiError
		if errors.As(err, &a) && a.Code == "not_found" {
			return
		}
		if !b.h.check("browser", "output", err) || out.ExitCode != nil && out.Next == offset {
			return
		}
		offset = out.Next
	}
}
