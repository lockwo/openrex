// Command resumefake stands in for a program that reports how to resume it
// with OSC 7577, for tests/compare-resume.sh. Its file name is the program
// it pretends to be. It never runs anything.
//
// It appends how it was started to $FAKE_LOG, sends the report FAKE_RAW or
// FAKE_REPORT describe, then reads lines from standard input: "report" sends
// it again, "clear" clears it, and "quit" or the end of input exits.
//
//	FAKE_REPORT   the argv to report, its elements joined by "|" ("_" is "")
//	FAKE_CWD      the cwd to report
//	FAKE_PID      the pid to report, or %p for the parent's
//	FAKE_RAW      whole report bodies, joined by "#"; %P is the pid, %p the
//	              parent's pid and %T the time
//	FAKE_TIME_OFFSET  seconds added to the reported time
//	FAKE_BADMAC   send a wrong mac
//	FAKE_BEL      end with BEL instead of ST
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func expand(s string) string {
	offset, _ := strconv.ParseInt(os.Getenv("FAKE_TIME_OFFSET"), 10, 64)
	return strings.NewReplacer("%P", strconv.Itoa(os.Getpid()), "%p", strconv.Itoa(os.Getppid()),
		"%T", strconv.FormatInt(time.Now().Unix()+offset, 10)).Replace(s)
}

// send writes the reports in one write, so the terminal reads them together.
func send(bodies ...string) {
	token := os.Getenv("OSC7577_TOKEN")
	if token == "" {
		return
	}
	end := "\x1b\\"
	if os.Getenv("FAKE_BEL") != "" {
		end = "\a"
	}
	var out strings.Builder
	for _, body := range bodies {
		sum := sha256.Sum256([]byte(body + ":" + token))
		mac := hex.EncodeToString(sum[:])
		if os.Getenv("FAKE_BADMAC") != "" {
			mac = strings.Repeat("0", 64)
		}
		fmt.Fprintf(&out, "\x1b]7577;%s:mac=%s%s", body, mac, end)
	}
	tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
	if err != nil {
		return
	}
	tty.WriteString(out.String())
	tty.Close()
}

func report(clear bool) {
	if raw := os.Getenv("FAKE_RAW"); raw != "" && !clear {
		var bodies []string
		for part := range strings.SplitSeq(raw, "#") {
			bodies = append(bodies, expand(part))
		}
		send(bodies...)
		return
	}
	pid := os.Getenv("FAKE_PID")
	if pid == "" {
		pid = "%P"
	}
	body := "pid=" + pid + ":time=%T"
	if clear {
		send(expand(body + ":clear=1"))
		return
	}
	words := os.Getenv("FAKE_REPORT")
	if words == "" {
		return
	}
	var elems []string
	for w := range strings.SplitSeq(words, "|") {
		if w == "_" {
			w = ""
		}
		elems = append(elems, base64.StdEncoding.EncodeToString([]byte(w)))
	}
	body += ":argv=" + strings.Join(elems, ",")
	if cwd := os.Getenv("FAKE_CWD"); cwd != "" {
		body += ":cwd=" + base64.StdEncoding.EncodeToString([]byte(cwd))
	}
	send(expand(body))
}

func main() {
	if log := os.Getenv("FAKE_LOG"); log != "" {
		if f, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			cwd, _ := os.Getwd()
			quoted := make([]string, len(os.Args))
			for i, a := range os.Args {
				quoted[i] = strconv.Quote(a)
			}
			token := "unset"
			if os.Getenv("OSC7577_TOKEN") != "" {
				token = "set"
			}
			kept, ok := os.LookupEnv("CLAUDE_CONFIG_DIR")
			if !ok {
				kept = "-"
			}
			fmt.Fprintf(f, "started %s argv=[%s] cwd=%s token=%s CLAUDE_CONFIG_DIR=%s\n", filepath.Base(os.Args[0]), strings.Join(quoted, ","), cwd, token, kept)
			f.Close()
		}
	}
	report(false)
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		switch strings.TrimSpace(sc.Text()) {
		case "report":
			report(false)
		case "clear":
			report(true)
		case "quit":
			return
		}
	}
}
