package server

import (
	"fmt"
	"testing"
)

// A long-running server opens and closes windows without end. The marks
// that order windows by focus must not outlive the windows, except those
// an undo can still bring back.
func TestWindowFocusForgetsClosedWindows(t *testing.T) {
	s := New()
	t.Cleanup(func() { s.Close() })
	s.mu.Lock()
	s.tree.Sessions = []session{{sessionHead: sessionHead{ID: "session:focus-test"}, Windows: []window{{windowHead: windowHead{ID: "window:focus-live"}}}}}
	s.undo.stacks = map[string][]*closeHold{"client:focus-test": {{kind: holdWindow, win: window{windowHead: windowHead{ID: "window:focus-held"}}}}}
	s.recordWindowFocus("session:focus-test", "window:focus-live")
	s.recordWindowFocus("session:focus-test", "window:focus-held")
	for i := range 10000 {
		s.recordWindowFocus("session:focus-test", fmt.Sprintf("window:focus-closed-%d", i))
	}
	// The synthetic session and hold have no terminals for Close to end.
	s.tree.Sessions, s.undo.stacks = []session{}, nil
	s.mu.Unlock()
	windowFocus.Lock()
	defer windowFocus.Unlock()
	mine := 0
	for _, m := range windowFocus.at {
		if m.server == s.InstanceID {
			mine++
		}
	}
	if mine > 1000 {
		t.Errorf("the record keeps %d marks after 10000 windows closed", mine)
	}
	for _, id := range []string{"window:focus-live", "window:focus-held"} {
		if _, ok := windowFocus.at[id]; !ok {
			t.Errorf("the mark of %s, which still exists, was swept", id)
		}
	}
}
