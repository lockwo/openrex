package machineid

import "testing"

// The token is Rex's for the same machine ID, however the ID is written,
// and an ID that is not one gives none.
func TestDerive(t *testing.T) {
	const want = "999bafbf6da5b2728f3c7c39e0106cb4"
	for _, id := range []string{"e1b15604c51c5698bb8200b081c7a8c3", "E1B15604-C51C-5698-BB82-00B081C7A8C3\n"} {
		if got := derive(id); got != want {
			t.Errorf("derive(%q) = %q, want %q", id, got, want)
		}
	}
	for _, id := range []string{"", "  \n", "0000-0000", "not-hex", "e1b1x604"} {
		if got := derive(id); got != "" {
			t.Errorf("derive(%q) = %q, want none", id, got)
		}
	}
}
