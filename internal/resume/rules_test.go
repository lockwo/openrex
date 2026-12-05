package resume

import (
	"slices"
	"strings"
	"testing"
)

const testUUID = "015d3962-6f9e-45c3-92bc-c7cef5068215"

func policy(t *testing.T, sets ...[2]any) *Policy {
	t.Helper()
	s := NewSettings("/home/u")
	for i, kv := range sets {
		if msg, _ := s.Set(kv[0].(string), kv[1], "init.lua:"+string(rune('1'+i))); msg != "" {
			t.Fatal(msg)
		}
	}
	return s.Compile(false)
}

func TestCheckBuildsCommandFromRuleAndLaunchLine(t *testing.T) {
	p := policy(t, [2]any{"resume.trust.claude.dir", "~/code"})
	report := []string{"claude", "--resume", testUUID, "--model", "x", "$(reboot)"}
	for _, tt := range []struct {
		name   string
		launch []string
		cwd    string
		owner  string
		want   []string
		reason string
	}{
		{"kept flags in launch order", []string{"claude", "--dangerously-skip-permissions", "--model=opus", "-c", "fix the tests"}, "/home/u/code/x", "claude",
			[]string{"claude", "--resume", testUUID, "--dangerously-skip-permissions", "--model=opus"}, ""},
		{"npm install", []string{"node", "/opt/homebrew/bin/claude", "--model", "opus"}, "/home/u/code", "node",
			[]string{"claude", "--resume", testUUID, "--model", "opus"}, ""},
		{"own resume part skipped", []string{"claude", "--resume", testUUID}, "/home/u/code", "claude", []string{"claude", "--resume", testUUID}, ""},
		{"print", []string{"claude", "--print", "hi"}, "/home/u/code", "claude", nil, "flag_not_listed"},
		{"value missing", []string{"claude", "--model"}, "/home/u/code", "claude", nil, "flag_value"},
		{"subcommand", []string{"claude", "--model", "mcp", "mcp", "list"}, "/home/u/code", "claude", nil, "word_excepted"},
		{"outside dir", []string{"claude"}, "/home/u/codex", "claude", nil, "dir_not_allowed"},
		{"another program", []string{"pi"}, "/home/u/code", "pi", nil, "program_differs"},
	} {
		v := p.Check(report, tt.cwd, Owner{Name: tt.owner, Exe: "/bin/" + tt.owner, Argv: tt.launch})
		if v.Reason != tt.reason || tt.reason == "" && (!v.Trusted || !slices.Equal(v.Command, tt.want)) {
			t.Errorf("%s: %+v", tt.name, v)
		}
	}
	if v := p.Check(report, "/home/u/code", Owner{Name: "claude", Argv: []string{"claude"}, Wrapper: "time"}); v.Reason != "wrapped" {
		t.Errorf("wrapped: %+v", v)
	}
	// A rule without flags trusts its command with nothing after it.
	if v := p.Check([]string{"pi", "--session", testUUID, "--x"}, "/", Owner{Name: "pi", Argv: []string{"pi"}}); v.Reason != "flags_differ" {
		t.Errorf("pi: %+v", v)
	}
	if v := p.Check([]string{"/usr/bin/claude", "--resume", testUUID}, "/home/u/code", Owner{Name: "claude", Argv: []string{"claude"}}); v.Reason != "no_rule" {
		t.Errorf("a path is not the rule's name: %+v", v)
	}
}

func TestCheckSavedFollowsChangedRules(t *testing.T) {
	saved := []string{"claude", "--resume", testUUID, "--model", "opus"}
	if v := policy(t).CheckSaved(saved, "/x"); !v.Trusted {
		t.Fatalf("%+v", v)
	}
	if v := policy(t, [2]any{"resume.trust.claude.flags.--model", "drop"}).CheckSaved(saved, "/x"); v.Reason != "flags_differ" {
		t.Fatalf("dropped flag: %+v", v)
	}
	if v := policy(t, [2]any{"resume.defaults", false}).CheckSaved(saved, "/x"); v.Reason != "no_rule" {
		t.Fatalf("defaults off: %+v", v)
	}
	under := policy(t, [2]any{"resume.trust.nvim", map[string]any{"command": []any{"nvim", "-S", Matcher{Kind: "under", Dir: "/s"}}}})
	if v := under.Check([]string{"nvim", "-S", "/s/../etc/x.vim"}, "/", Owner{Name: "nvim", Argv: []string{"nvim"}}); v.Reason != "no_rule" {
		t.Fatalf("a path with .. matched rex.match.under: %+v", v)
	}
}

func TestDetectMatchesLaunchLineWordForWord(t *testing.T) {
	p := policy(t, [2]any{"resume.trust.ssh", map[string]any{
		"command": []any{"ssh", Matcher{Kind: "any"}},
		"flags":   map[string]any{"-A": "keep", "-v": "drop", "-p": map[string]any{"1": "keep", "values": float64(1)}},
		"detect":  true,
	}})
	for launch, want := range map[string]string{
		"/usr/bin/ssh -p 2200 -v -A devbox": "ssh -p 2200 -A devbox",
		"ssh devbox ls":                     "extra_argument",
		"ssh -p2200 devbox":                 "flag_not_listed",
		"ssh":                               "extra_argument",
	} {
		v, ok := p.Detect(Owner{Name: "ssh", Argv: strings.Fields(launch)}, "/")
		got := v.Reason
		if v.Trusted {
			got = strings.Join(v.Command, " ")
		}
		if !ok || got != want {
			t.Errorf("%s: %v %+v", launch, ok, v)
		}
	}
	if _, ok := p.Detect(Owner{Name: "htop", Argv: []string{"htop"}}, "/"); ok {
		t.Error("a program no rule names was detected")
	}
}
