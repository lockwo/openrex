package server

import (
	"os"
	"testing"
)

// The job file Rex 1.0.1 wrote to resume claude in nushell, with its
// directory renamed.
func TestNuJobMatchesRex(t *testing.T) {
	want, err := os.ReadFile("testdata/rex-1.0.1-job.nu")
	if err != nil {
		t.Fatal(err)
	}
	got := nuJob("/jobs/resume-job-1", []string{"claude", "--resume", "015d3962-6f9e-45c3-92bc-c7cef5068215"}, nil)
	if got != string(want) {
		t.Fatalf("job differs from Rex's:\n%s", got)
	}
}

func TestNuWord(t *testing.T) {
	for in, want := range map[string]string{
		"--model=x,y@z%": "--model=x,y@z%",
		"":               "''",
		"a b":            "'a b'",
		"é":              "'é'",
		"it's":           `"it\u{27}s"`,
		"a\tb":           `"a\u{9}b"`,
	} {
		if got := nuWord(in); got != want {
			t.Errorf("nuWord(%q) = %s, want %s", in, got, want)
		}
	}
}
