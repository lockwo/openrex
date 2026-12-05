// Command queryprobe asks its terminal the questions programs ask at
// startup, for tests/compare-queries.sh. It runs in a pane whose terminal
// is already raw (stty raw -echo), sends each query followed by a primary
// device attributes request (DA1) as a sentinel, and records every byte
// that comes back until the sentinel's reply, and then for a short while
// longer so a reply sent twice shows. Each line of the file it writes is a
// query's name and the quoted reply, without the sentinel's. XTVERSION's
// version is replaced by VERSION when it is $TERM_PROGRAM_VERSION.
//
//	queryprobe FILE
package main

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"time"
)

const sentinel = "\x1b[?62;22c"

var queries = []struct{ name, seq string }{
	{"DA1", "\x1b[c"},
	{"DA2", "\x1b[>c"},
	{"DA3", "\x1b[=c"},
	{"XTVERSION", "\x1b[>q"},
	{"kitty keyboard", "\x1b[?u"},
	{"OSC 4 color 1 ST", "\x1b]4;1;?\x1b\\"},
	{"OSC 4 color 1 BEL", "\x1b]4;1;?\a"},
	{"OSC 4 color 255", "\x1b]4;255;?\x1b\\"},
	{"DECRQM ?2004", "\x1b[?2004$p"},
	{"DECRQM 4", "\x1b[4$p"},
	{"DECRQM ?25", "\x1b[?25$p"},
	{"DECRQM ?1049", "\x1b[?1049$p"},
	{"DECRQM ?2026", "\x1b[?2026$p"},
	{"DECRQM ?2027", "\x1b[?2027$p"},
	{"DECRQM ?2031", "\x1b[?2031$p"},
	{"DECRQM ?9999", "\x1b[?9999$p"},
	{"DSR 5n", "\x1b[5n"},
	{"DSR 6n", "\x1b[6n"},
	{"DSR ?6n", "\x1b[?6n"},
	{"color scheme ?996n", "\x1b[?996n"},
	{"14t", "\x1b[14t"},
	{"16t", "\x1b[16t"},
	{"18t", "\x1b[18t"},
	{"19t", "\x1b[19t"},
	{"21t", "\x1b[21t"},
	{"XTGETTCAP TN", "\x1bP+q544E\x1b\\"},
	{"XTGETTCAP Co", "\x1bP+q436f\x1b\\"},
	{"DECRQSS m", "\x1bP$qm\x1b\\"},
	{"DECRQSS r", "\x1bP$qr\x1b\\"},
	{"DECRQSS SP q", "\x1bP$q q\x1b\\"},
	{"OSC 10", "\x1b]10;?\x1b\\"},
	{"OSC 11", "\x1b]11;?\x1b\\"},
	{"OSC 12", "\x1b]12;?\x1b\\"},
	{"ENQ", "\x05"},
	{"OSC 52 read", "\x1b]52;c;?\x1b\\"},
	{"XTSMGRAPHICS", "\x1b[?1;1S"},
	{"OSC 7501 query ST", "\x1b]7501;?\x1b\\"},
	{"OSC 7501 query BEL", "\x1b]7501;?\a"},
	{"in-band size 2048", "\x1b[?2048h\x1b[?2048l"},
	{"after text 6n", "abc\x1b[6n"},
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: queryprobe FILE")
		os.Exit(2)
	}
	in := make(chan []byte, 64)
	go func() {
		for {
			b := make([]byte, 4096)
			n, err := os.Stdin.Read(b)
			if n > 0 {
				in <- b[:n]
			}
			if err != nil {
				close(in)
				return
			}
		}
	}()
	version := os.Getenv("TERM_PROGRAM_VERSION")
	var out strings.Builder
	for _, q := range queries {
		os.Stdout.WriteString(q.seq + "\x1b[c")
		var got []byte
		want := 1
		if q.name == "DA1" {
			want = 2
		}
		deadline := time.After(3 * time.Second)
	wait:
		for bytes.Count(got, []byte(sentinel)) < want {
			select {
			case b, ok := <-in:
				if !ok {
					break wait
				}
				got = append(got, b...)
			case <-deadline:
				got = append(got, "(no sentinel)"...)
				break wait
			}
		}
		// A second copy of a reply, from a client, comes a little later.
		late := time.After(300 * time.Millisecond)
	linger:
		for {
			select {
			case b, ok := <-in:
				if !ok {
					break linger
				}
				got = append(got, b...)
			case <-late:
				break linger
			}
		}
		if i := bytes.LastIndex(got, []byte(sentinel)); i >= 0 {
			got = append(got[:i:i], got[i+len(sentinel):]...)
		}
		reply := fmt.Sprintf("%q", got)
		if version != "" {
			reply = strings.ReplaceAll(reply, "rex "+version, "rex VERSION")
		}
		fmt.Fprintf(&out, "%s\t%s\n", q.name, reply)
	}
	os.Stdout.WriteString("\r\n")
	if err := os.WriteFile(os.Args[1], []byte(out.String()), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Stdout.WriteString("done\r\n")
}
