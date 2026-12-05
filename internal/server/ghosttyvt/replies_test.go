package ghosttyvt

import "testing"

// Ghostty answers queries through the Go callbacks, in order, and each
// terminal hears only its own.
func TestReplies(t *testing.T) {
	a, err := New(80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := New(80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := a.Resize(100, 30, 9, 18); err != nil {
		t.Fatal(err)
	}
	if err := a.SetXtversion("rex9.9"); err != nil {
		t.Fatal(err)
	}
	if err := a.SetTerminfoName("xterm-256color"); err != nil {
		t.Fatal(err)
	}
	a.SetColorScheme(true)
	if err := a.Write([]byte("\x1b[>q\x1b[?996n\x1b[14t\x1b[18tx\x1b[6n\x1bP+q544E\x1b\\\x1b]7501;?\x1b\\\x1b[c")); err != nil {
		t.Fatal(err)
	}
	want := "\x1bP>|rex9.9\x1b\\\x1b[?997;2n\x1b[4;540;900t\x1b[8;30;100t\x1b[1;2R\x1bP1+r544E=787465726D2D323536636F6C6F72\x1b\\" +
		"\x1b]7501;?:states=idle,working,done,blocked,error:kinds=permission,question,auth\x1b\\\x1b[?62;22c"
	if got := string(a.TakeReplies()); got != want {
		t.Fatalf("replies\n got %q\nwant %q", got, want)
	}
	if err := b.Write([]byte("\x1b[>q\x1b[?996n")); err != nil {
		t.Fatal(err)
	}
	if got := string(b.TakeReplies()); got != "\x1bP>|libghostty\x1b\\\x1b[?997;1n" {
		t.Fatalf("other terminal's replies %q", got)
	}
	if len(a.TakeReplies()) != 0 {
		t.Fatal("replies taken twice")
	}
}
