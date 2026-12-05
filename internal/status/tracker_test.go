package status

import (
	"strings"
	"testing"
)

func TestFragmentedStatus(t *testing.T) {
	var tr Tracker
	feed := func(s string) {
		for _, b := range []byte(s) {
			tr.Feed([]byte{b})
		}
	}
	feed("\x1b]7501;state=done:app=deploy\a\x1b]7501;state=blocked:kind=auth:id=west:msg=TG9naW4\x1b\\")
	r := tr.Active()
	if r == nil || r.App != "deploy" || r.Msg != "Login" || r.Kind != "auth" {
		t.Fatal(r)
	}
	feed("\x1b]7501;state=error:id=west:msg=Cg==\a")
	if tr.Active().State != "blocked" {
		t.Fatal("control character replaced record")
	}
	feed("\x1b]133;A\a")
	if tr.Active().State != "done" {
		t.Fatal("wrong lifetime")
	}
	feed("\x1bc")
	if tr.Active() != nil {
		t.Fatal("reset left stale record")
	}
}
func TestLimitsAndDetection(t *testing.T) {
	var tr Tracker
	if n := tr.Feed([]byte("\x1bP\x1b]7501;?\a\x1b\\\x1b]7501;?\x1b\\")); n != 1 {
		t.Fatal(n)
	}
	tr.Feed([]byte("\x1b]7501;state=done:msg=" + strings.Repeat("a", 8192) + "\x1b\\"))
	if tr.Active() != nil {
		t.Fatal("oversized report accepted")
	}
	tr.Feed([]byte("\x1b]7501;state=working:id=foo/test\a\x1b]7501;state=clear:id=foo\a"))
	if tr.Active() != nil {
		t.Fatal("descendant retained")
	}
}
