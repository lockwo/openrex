package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	r, leave, err := s.enterClient(r)
	defer leave()
	code, data := 0, any(nil)
	if err == nil {
		code, data, err = s.route(w, r)
	}
	if err != nil {
		if errors.Is(err, context.Canceled) && r.Context().Err() != nil {
			return
		}
		var f *fault
		code = http.StatusInternalServerError
		if errors.As(err, &f) {
			code = f.code
		}
		data = map[string]string{"error": err.Error()}
	}
	w.WriteHeader(code)
	if code != http.StatusNoContent {
		_ = json.NewEncoder(w).Encode(data)
	}
}

func methodError(w http.ResponseWriter, allow string) error {
	w.Header().Set("Allow", allow)
	return &fault{405, "method not allowed"}
}

func body[T any](r *http.Request) (T, error) {
	var value *T
	err := decodeJSON(r.Body, &value)
	if err != nil || value == nil {
		var zero T
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return zero, &fault{413, "request body too large"}
		}
		if err != nil {
			return zero, &fault{400, "invalid JSON: " + err.Error()}
		}
		return zero, &fault{400, "expected a JSON object"}
	}
	return *value, nil
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) (int, any, error) {
	p, ok := strings.CutPrefix(r.URL.Path, "/api/")
	missing := &fault{404, "endpoint not found"}
	if !ok || p == "" {
		return 0, nil, missing
	}
	kind, tail, more := strings.Cut(p, "/")
	if !more {
		switch kind {
		case "rpc":
			if r.Method == http.MethodGet {
				return 200, RexHelp(), nil
			}
			if r.Method != http.MethodPost {
				return 0, nil, methodError(w, "GET, POST")
			}
			req, err := body[struct {
				Method  string          `json:"method"`
				Payload json.RawMessage `json:"payload"`
			}](r)
			if err != nil {
				return 0, nil, err
			}
			if req.Method == "help.all" {
				return 200, RexHelp(), nil
			}
			if req.Method == "session.list_clients" || req.Method == "client.list" {
				v, err := s.httpClientCall(req.Method, req.Payload)
				return 200, v, err
			}
			if req.Method == "client.inspect" {
				v, err := s.httpClientInspect(req.Payload)
				return 200, v, err
			}
			for _, m := range catalog {
				if m.name == req.Method && m.connection {
					return 0, nil, &fault{400, "method requires a persistent Rex control connection"}
				}
			}
			v, err := s.RexCall(r.Context(), "", req.Method, req.Payload)
			if errors.Is(err, ErrRexMethod) {
				return 0, nil, missing
			}
			return 200, v, err
		case "sessions":
			if r.Method == http.MethodGet {
				v, e := s.list()
				return 200, v, e
			}
			if r.Method != http.MethodPost {
				return 0, nil, methodError(w, "GET, POST")
			}
		case "windows", "splits":
			if r.Method != http.MethodPost {
				return 0, nil, methodError(w, "POST")
			}
		default:
			return 0, nil, missing
		}
		p, e := body[launch](r)
		if e != nil {
			return 0, nil, e
		}
		if (kind == "windows" && p.SessionID == "") || (kind == "splits" && p.BlockID == "") {
			return 0, nil, &fault{400, "missing target ID"}
		}
		v, e := s.create(kind, p)
		return 201, v, e
	}
	key, action, nested := strings.Cut(tail, "/")
	if key == "" {
		return 0, nil, missing
	}
	if !nested && kind == "clients" {
		// A closing browser tab says goodbye without its client headers, so
		// this request does not itself keep the client present.
		if r.Method != http.MethodDelete {
			return 0, nil, methodError(w, "DELETE")
		}
		s.ForgetClient(key)
		return 204, nil, nil
	}
	if !nested && (kind == "sessions" || kind == "blocks") {
		if r.Method != http.MethodDelete {
			return 0, nil, methodError(w, "DELETE")
		}
		return 204, nil, s.remove(kind, key)
	}
	if kind != "blocks" || !nested {
		return 0, nil, missing
	}
	t, e := s.get(key, action == "output")
	if e != nil {
		return 0, nil, e
	}
	switch action {
	case "output":
		if r.Method != http.MethodGet {
			return 0, nil, methodError(w, "GET")
		}
		q := r.URL.Query()
		var offset int64
		if q.Has("offset") {
			offset, e = strconv.ParseInt(q.Get("offset"), 10, 64)
			if e != nil || offset < 0 {
				return 0, nil, &fault{400, "offset must be a nonnegative byte position"}
			}
		}
		var wait bool
		if q.Has("wait") {
			wait, e = strconv.ParseBool(q.Get("wait"))
			if e != nil {
				return 0, nil, &fault{400, "wait must be 0 or 1"}
			}
		}
		v, e := t.output(r.Context(), offset, wait)
		return 200, v, e
	case "input":
		if r.Method != http.MethodPost {
			return 0, nil, methodError(w, "POST")
		}
		v, e := body[struct {
			Data *string `json:"data"`
		}](r)
		if e != nil {
			return 0, nil, e
		}
		if v.Data == nil {
			return 0, nil, &fault{400, "missing base64 data"}
		}
		b, err := base64.StdEncoding.DecodeString(*v.Data)
		if err != nil {
			return 0, nil, &fault{400, "invalid base64 data"}
		}
		if err := t.send(b); err != nil {
			return 0, nil, &fault{409, "terminal input: " + err.Error()}
		}
		return 204, nil, nil
	case "resize":
		if r.Method != http.MethodPost {
			return 0, nil, methodError(w, "POST")
		}
		v, e := body[struct {
			Cols int `json:"cols"`
			Rows int `json:"rows"`
		}](r)
		if e != nil {
			return 0, nil, e
		}
		if v.Cols < 1 || v.Cols > 32767 || v.Rows < 1 || v.Rows > 32767 {
			return 0, nil, &fault{400, "cols and rows must be in [1,32767]"}
		}
		if err := t.resize(v.Cols, v.Rows); err != nil {
			return 0, nil, &fault{409, "terminal resize: " + err.Error()}
		}
		return 204, nil, nil
	default:
		return 0, nil, missing
	}
}
