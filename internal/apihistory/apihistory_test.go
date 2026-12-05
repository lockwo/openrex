package apihistory

import (
	"errors"
	"testing"
)

func TestNegotiate(t *testing.T) {
	for _, c := range []struct {
		rev, min uint32
		want     int
		refused  string
	}{
		{0, 0, 0, ""},
		{24, 0, 24, ""},
		{24, 30, 24, ""},
		{20, 32, 20, ""},
		{40, 31, 31, ""},
		{4294967295, 0, 31, ""},
		{40, 32, 0, "no common API revision: server speaks 0 to 31, client needs 32 to 40; update the server"},
		{40, 50, 0, "no common API revision: server speaks 0 to 31, client needs 40 to 40; update the server"},
	} {
		got, err := Negotiate(c.rev, c.min)
		var refused NoCommonRevision
		if c.refused != "" {
			if !errors.As(err, &refused) || err.Error() != c.refused {
				t.Errorf("Negotiate(%d, %d) = %d, %v; want refusal %q", c.rev, c.min, got, err, c.refused)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("Negotiate(%d, %d) = %d, %v; want %d", c.rev, c.min, got, err, c.want)
		}
	}
}

func TestTranslate(t *testing.T) {
	for _, c := range []struct {
		name, dir, in, want string
		rev                 int
	}{
		// A rename keeps the member's place and goes back in responses.
		{"session.new_split", "up", `{"session_id":"s","anchor_block_id":"b","side":"after"}`, `{"session_id":"s","anchor_id":"b","side":"after"}`, 0},
		{"session.new_split", "down", `{"anchor_id":"b","block_ids":["x"]}`, `{"anchor_block_id":"b","block_ids":["x"]}`, 0},
		{"session.new_split", "up", `{"anchor_block_id":"b"}`, `{"anchor_block_id":"b"}`, 1},
		// A hide reaches through every element of an array.
		{"session.view", "down", `{"windows":[{"window_id":"w","tiled_zoomed_block_id":"b","layers":[{"layer_id":"l","state":"normal"}]},{"window_id":"v"}]}`, `{"windows":[{"window_id":"w","layers":[{"layer_id":"l"}]},{"window_id":"v"}]}`, 8},
		{"session.view", "down", `{"windows":[{"window_id":"w","tiled_zoomed_block_id":"b","layers":[{"state":"normal"}]}]}`, `{"windows":[{"window_id":"w","layers":[{"state":"normal"}]}]}`, 9},
		// Requests lose members their revision didn't have.
		{"session.create", "up", `{"label":"x","idempotency_key":"k"}`, `{"label":"x"}`, 25},
		{"session.create", "up", `{"label":"x","idempotency_key":"k"}`, `{"label":"x","idempotency_key":"k"}`, 26},
		// A payload of another kind is left alone.
		{"session.create", "up", `[1]`, `[1]`, 0},
		{"session.create", "up", `null`, `null`, 0},
	} {
		var out []byte
		var err error
		if c.dir == "up" {
			out, err = Upgrade(c.rev, c.name, []byte(c.in))
		} else {
			out, err = Downgrade(c.rev, c.name, []byte(c.in))
		}
		if err != nil || string(out) != c.want {
			t.Errorf("%s %s at %d: %s = %s, %v; want %s", c.dir, c.name, c.rev, c.in, out, err, c.want)
		}
	}
}

func TestRenameConflict(t *testing.T) {
	_, err := Upgrade(0, "session.new_split", []byte(`{"anchor_block_id":"","anchor_id":""}`))
	want := `compat: change at revision 1 (session.new_split: renamed /anchor_block_id to /anchor_id): jsonchange: cannot rename /anchor_block_id to "anchor_id": the object already has that member`
	if err == nil || err.Error() != want {
		t.Fatalf("got %v, want %s", err, want)
	}
}

func TestAdded(t *testing.T) {
	if Exists("server.stop", 3) || !Exists("server.stop", 4) || !Exists("session.view", 0) {
		t.Fatal("server.stop is revision 4's, and session.view every revision's")
	}
	if at, ok := Since("client_prompt_requested"); !ok || at != 17 {
		t.Fatalf("client_prompt_requested: %d %v", at, ok)
	}
}
