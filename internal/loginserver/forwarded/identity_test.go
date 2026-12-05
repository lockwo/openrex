package forwarded

import (
	"encoding/base64"
	"testing"
)

func TestRoundTripAndRexWireForm(t *testing.T) {
	// The value Rex's login server sent for a root caller on its socket.
	rex := "eyJ2IjoxLCJwcmluY2lwYWwiOnsia2luZCI6InBlZXIiLCJ0cmFuc3BvcnQiOiJ1bml4IiwiZGlzcGxheSI6InVpZCAwIiwicmVtb3RlX2FkZHIiOiJAIiwidWlkIjowLCJnaWQiOjAsInBpZCI6NjYxN30sImFjY291bnQiOiJib2IifQ"
	id, err := Decode(rex)
	if err != nil {
		t.Fatal(err)
	}
	if id.Account != "bob" || id.Principal["display"] != "uid 0" || id.Principal["uid"] != float64(0) {
		t.Fatalf("decoded %+v", id)
	}
	enc, err := Encode(id)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Decode(enc)
	if err != nil || again.Account != "bob" || again.Principal["pid"] != float64(6617) {
		t.Fatalf("round trip: %+v %v", again, err)
	}
	for _, bad := range []string{"", "garbage!", base64.RawURLEncoding.EncodeToString([]byte(`{"v":2,"principal":{"kind":"peer"},"account":"bob"}`)),
		base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"principal":{},"account":"bob"}`)),
		base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"principal":{"kind":"peer"}}`))} {
		if _, err := Decode(bad); err == nil {
			t.Errorf("Decode(%q) accepted", bad)
		}
	}
}
