package terminalfmt

import (
	"strings"
	"testing"
)

func TestRenderScrollbackAndRedraw(t *testing.T) {
	data := []byte("first\r\nsecond\r\nwrong\r\x1b[K\x1b[31mright\x1b[0m\x1b[6n")
	o := Options{Columns: 10, Rows: 2, Scrollback: true}
	plain, err := Render(data, o)
	if err != nil || plain != "first\nsecond\nright" {
		t.Fatalf("text %q: %v", plain, err)
	}
	o.Styled = true
	styled, err := Render(data, o)
	if err != nil || !strings.Contains(styled, "\x1b[") || strings.Contains(styled, "wrong") || !strings.Contains(styled, "\r\n") {
		t.Fatalf("VT %q: %v", styled, err)
	}
}

func TestRenderExplicitSpacesAndWideText(t *testing.T) {
	data := []byte("\x1b]2;ignored title\x07\ue000界  \r\n\r\nnext ")
	o := Options{Columns: 9, Rows: 4, KeepSpaces: true}
	got, err := Render(data, o)
	if err != nil || got != "\ue000界  \n\nnext " {
		t.Fatalf("text %q: %v", got, err)
	}
	o.Styled, o.KeepRows = true, true
	got, err = Render(data, o)
	if err != nil || got != "\ue000界  \r\n\r\nnext \r\n" {
		t.Fatalf("VT %q: %v", got, err)
	}
	o = Options{Columns: 9, Rows: 4, Padded: true}
	got, err = Render(data, o)
	if err != nil || got != "\ue000界      \n         \nnext     \n         " {
		t.Fatalf("rectangular text %q: %v", got, err)
	}
}
