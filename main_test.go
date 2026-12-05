package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGateway(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	h := gateway(handler, handler, "secret", nil)
	for _, tt := range []struct {
		host, origin, auth string
		want               int
	}{{"localhost:7731", "", "", 401}, {"localhost:7731", "", "Bearer wrong", 401}, {"localhost:7731", "", "Bearer secret", 204}, {"localhost:7731", "http://localhost:7731", "Bearer secret", 204}, {"localhost:7731", "https://other.example", "Bearer secret", 403}, {"other.example", "", "Bearer secret", 403}} {
		r := httptest.NewRequest("POST", "http://"+tt.host+"/api/sessions", nil)
		r.Header.Set("Authorization", tt.auth)
		r.Header.Set("Origin", tt.origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tt.want {
			t.Errorf("host=%s origin=%s: %d, want %d", tt.host, tt.origin, w.Code, tt.want)
		}
	}
}
