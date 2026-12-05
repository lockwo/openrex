package resume

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func signed(body, token string) []byte {
	return []byte(fmt.Sprintf("%s:mac=%x", body, sha256.Sum256([]byte(body+":"+token))))
}

func TestProtocolPublishedVectors(t *testing.T) {
	// Public test vectors from the specification, not credentials.
	const token = "dummy-token-replace-me"
	const now = 1795543200
	for _, tt := range []struct {
		wire  string
		clear bool
		args  []string
	}{
		{"pid=74877:time=1795543200:clear=1:mac=c30603369f98fef581a4098be889175b0c74f0641e49f8b25f4326cb38f97c93", true, nil},
		{"pid=74877:time=1795543200:argv=bnZpbQ==,LVM=,L2hvbWUvdXNlci8ubG9jYWwvc3RhdGUvbnZpbS9zZXNzaW9ucy84ZjJjMWQudmlt:mac=9dbb99bfb856749a87563839d7ce9062818d78cf25909db93f309e0cd3b1909b", false, []string{"nvim", "-S", "/home/user/.local/state/nvim/sessions/8f2c1d.vim"}},
	} {
		r := parse([]byte(tt.wire), token, now)
		if !r.valid || r.pid != 74877 || r.clear != tt.clear || !slices.Equal(r.Argv, tt.args) {
			t.Fatal("published report not decoded")
		}
	}
}

func TestProtocolIgnoresVersusRejects(t *testing.T) {
	const now = 2000
	token := Token()
	for _, tt := range []struct {
		body  string
		pid   int
		valid bool
	}{
		{"extra=x:argv=YQ,,Yg==:pid=3:time=2000", 3, true},
		{"pid=3:time=1940:clear=1", 3, true}, {"pid=3:time=2060:clear=1", 3, true},
		{"pid=3:time=1939:clear=1", 0, false}, {"pid=3:time=2061:clear=1", 0, false},
		{"pid=3:time=99999999999999999999:clear=1", 0, false}, {"pid=03:time=2000:clear=1", 0, false},
		{"pid=3:time=2000:argv=YQ==:clear=1", 3, false}, {"pid=3:time=2000:clear=0", 3, false},
		{"pid=3:time=2000:argv=YQ=", 3, false}, {"pid=3:time=2000:argv=Yf==", 3, false},
		{"pid=3:time=2000:argv=YQ==,woA=", 3, false}, {"pid=3:time=2000:argv=YQ==,/w==", 3, false},
		{"pid=3:time=2000:argv=Li94", 3, false}, {"pid=3:time=2000:argv=LXg=", 3, false},
		{"pid=3:time=2000:argv=", 3, false}, {"pid=3:time=2000:cwd=LmRp:cLeAr=1", 3, false},
		{"pid=3:time=2000:clear=1:unknown=x;y", 3, false}, {"pid=3:time=2000:clear=1:xx=x:xx=y", 3, false},
		{"pid=3:time=2000:clear=1:need=new", 3, false}, {"pid=3:time=2000:clear=1:need=clear,argv", 3, true},
		{"pid=3:time=2000:clear=1:mac=old", 3, false}, {"pid=3:time=2000:notapair:clear=1", 3, false},
		// Rex limits a report's length, not how many arguments it has.
		{"pid=3:time=2000:argv=" + strings.Repeat("YQ,", 300) + "YQ", 3, true},
	} {
		r := parse(signed(tt.body, token), token, now)
		if r.pid != tt.pid || r.valid != tt.valid {
			t.Fatalf("%s: pid=%d valid=%v", tt.body, r.pid, r.valid)
		}
	}
	b := signed("time=2000:pid=3:clear=1", token)
	for _, bad := range [][]byte{append(slices.Clone(b), ' '), []byte(strings.ToUpper(string(b))), signed("pid=3:time=2000:clear=1", Token()), []byte("?")} {
		if parse(bad, token, now).pid != 0 {
			t.Fatal("accepted malformed authentication")
		}
	}
}

func TestScannerBoundaries(t *testing.T) {
	token := Token()
	b := signed("time=2000:pid=3:clear=1", token)
	wire := "\x1b]7577;" + string(b)
	for _, end := range []string{"\a", "\x1b\\"} {
		packet := wire + end
		for split := 0; split <= len(packet); split++ {
			var s scanner
			got := 0
			emit := func(b []byte) {
				if parse(b, token, 2000).valid {
					got++
				}
			}
			s.feed([]byte(packet[:split]), emit)
			s.feed([]byte(packet[split:]), emit)
			if got != 1 {
				t.Fatalf("split %d lost report", split)
			}
		}
	}
	var s scanner
	count := 0
	// Do not deliver any prefix, embedded DCS, or cut/cancelled packet.
	s.feed([]byte(wire+strings.Repeat("q", maxBody)+"\a"+wire+"\x18\a\x1bP"+wire+"\a\x1b\\"+wire+"\a"), func([]byte) { count++ })
	if count != 1 || len(s.body) > maxBody {
		t.Fatalf("delivered %d packets", count)
	}
}
