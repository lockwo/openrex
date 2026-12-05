package script

import (
	"bytes"
	"strings"
	"testing"
)

func TestLuaResult(t *testing.T) {
	liveServer(t)
	var out, err bytes.Buffer
	code := Run([]string{"-", "n=4"}, strings.NewReader(`return {answer=rex.args.n*2,letters={"a","b"}}`), &out, &err)
	if code != 0 || out.String() != "{\"answer\":8,\"letters\":[\"a\",\"b\"]}\n" {
		t.Fatalf("%d, %s, %s", code, out.String(), err.String())
	}
}

func TestEmptyJSONArrayStaysAnArray(t *testing.T) {
	liveServer(t)
	var out, err bytes.Buffer
	if code := Run([]string{"-e", "return rex.args.items", "items=[]"}, nil, &out, &err); code != 0 || out.String() != "[]\n" {
		t.Fatalf("code %d, output %q, error %q", code, out.String(), err.String())
	}
}
func TestCycle(t *testing.T) {
	liveServer(t)
	var out, err bytes.Buffer
	code := Run([]string{"-e", `local t={}; t.t=t; return t`}, nil, &out, &err)
	if code != 1 || !strings.Contains(err.String(), "cyclic") {
		t.Fatal(code, err.String())
	}
}
