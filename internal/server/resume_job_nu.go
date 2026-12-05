package server

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

// nuResumeJob is the script a nushell runs with --execute to start a
// resumed program as its first job, as Rex writes it. Its arguments follow
// it: the job's directory, the program, its arguments, its command line for
// the history and pre_execution hooks and, when the program gets
// variables, their names and values.
const nuResumeJob = `do --env {|d, n, a, line|
let flat = {|l|
mut t = [$l]; mut o = []
while not ($t | is-empty) {
let x = $t.0; $t = ($t | skip 1)
match ($x | describe -d).type { list => { $t = $x ++ $t }, nothing => {}, _ => { $o = $o ++ [$x] } }
}
$o
}
let wrap = {|x, k|
let r = if ($x | describe -d).type == record { $x } else { {code: $x} }
let c = $r.condition?; let f = $r.code?
let args = {|| if $k == null { [] } else { [null ($env | get $k)] } }
let s = if ($f | describe -d).type != string { null } else if $k == null { $f } else {
"let before = null; let after = $env." + ($k | to nuon) + "\n" + $f
}
{
condition: {|| ($k == null or $k in $env) and (try {
($c == null or (do --env $c ...(do $args))) and ($s == null or ($s | nu-check --debug))
} catch {|e| print --stderr $e.rendered; false }) }
code: (if $s != null { $s } else { {||
try { do --env $f ...(do $args) } catch {|e| if $e.exit_code? == null { print --stderr $e.rendered } }
} })
}
}
let h = $env.config.hooks
let o = $h.pre_prompt?
let pre = (do $flat $o | each {|x| do $wrap $x null })
let exe = (do $flat $h.pre_execution? | each {|x| do $wrap $x null })
let edit = if ($exe | is-empty) { [] } else { [{|| commandline edit --replace $line }] }
let run = {||
if ($exe | is-not-empty) { commandline edit --replace '' }
try { ^rm -rf -- $d } catch {|e| print --stderr $e.rendered }
sleep 10ms
let t = (date now)
let s = try { run-external $n ...$a; 0 } catch {|e|
if $e.exit_code? != null { $e.exit_code } else {
print --stderr $"Error: ($e.details?.labels?.0?.text? | default $e.msg)"; 1
}
}
$env.CMD_DURATION_MS = (((date now) - $t) / 1ms | math floor | into string)
$env.LAST_EXIT_CODE = $s
sleep 10ms
}
$env.config.hooks.pre_prompt = (
[{|| $env.config.hooks.pre_prompt = $o }] ++ $pre ++ $edit ++ $exe ++ [$run] ++ $pre
)
} `

// nuResumeJobEnv is nuResumeJob for a program started with variables.
var nuResumeJobEnv = strings.Replace(strings.Replace(nuResumeJob, "{|d, n, a, line|", "{|d, n, a, line, v|", 1),
	"let s = try { run-external $n ...$a; 0 } catch",
	"let s = try {\nwith-env ($v | chunks 2 | reduce --fold {} {|kv, r| $r | upsert $kv.0 $kv.1 }) {\nrun-external $n ...$a; null\n}\n0\n} catch", 1)

func asciiAlnum(r rune) bool {
	return r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
}

func nuNeedsEscapes(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r == '\'' || r < 0x20 || r == 0x7f })
}

// nuString quotes s as a nushell string in which every character but an
// ASCII letter or digit is escaped.
func nuString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		if asciiAlnum(r) {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, `\u{%x}`, r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// nuWord is one word of a command line as a person would type it.
func nuWord(s string) string {
	if s != "" && !strings.ContainsFunc(s, func(r rune) bool { return !asciiAlnum(r) && !strings.ContainsRune("_-./:=+,@%", r) }) {
		return s
	}
	if nuNeedsEscapes(s) {
		return nuString(s)
	}
	return "'" + s + "'"
}

// nuJob is the job file for argv and its variables, kept in dir.
func nuJob(dir string, argv []string, env map[string]string) string {
	var b, line strings.Builder
	if len(env) > 0 {
		b.WriteString(nuResumeJobEnv)
	} else {
		b.WriteString(nuResumeJob)
	}
	b.WriteString(nuString(dir) + " " + nuString(argv[0]) + " [")
	line.WriteString("^" + nuWord(argv[0]))
	for i, a := range argv[1:] {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(nuString(a))
		line.WriteString(" " + nuWord(a))
	}
	b.WriteString("] " + nuString(line.String()))
	if len(env) > 0 {
		b.WriteString(" [")
		for i, n := range slices.Sorted(maps.Keys(env)) {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(nuString(n) + ", " + nuString(env[n]))
		}
		b.WriteString("]")
	}
	b.WriteString("\n")
	return b.String()
}

// nuExecuteArg is the --execute argument that runs the job file.
func nuExecuteArg(path string) string {
	if nuNeedsEscapes(path) {
		return "source " + nuString(path)
	}
	return "source '" + path + "'"
}

// nuChecked remembers, for a nushell executable as it is on disk, whether
// it starts a program with its words unchanged.
var nuChecked = struct {
	sync.Mutex
	m map[string]bool
}{m: map[string]bool{}}

// nuHookProbe is Rex's second check: it runs the job script's way of
// starting a program from the pre_prompt hooks, after a hook of its own.
const nuHookProbe = `def --env --wrapped main [_, p: string, ...a: string] {
$env.config.hooks.pre_prompt = ['print --no-newline "rex-nu-hook "']
do --env {|run|
let h = $env.config.hooks
let flat = {|l|
mut t = [$l]; mut o = []
while not ($t | is-empty) {
let x = $t.0; $t = ($t | skip 1)
match ($x | describe -d).type { list => { $t = $x ++ $t }, nothing => {}, _ => { $o = $o ++ [$x] } }
}
$o
}
let wrap = {|x, k|
let r = if ($x | describe -d).type == record { $x } else { {code: $x} }
let c = $r.condition?; let f = $r.code?
let args = {|| if $k == null { [] } else { [null ($env | get $k)] } }
let s = if ($f | describe -d).type != string { null } else if $k == null { $f } else {
"let before = null; let after = $env." + ($k | to nuon) + "\n" + $f
}
{
condition: {|| ($k == null or $k in $env) and (try {
($c == null or (do --env $c ...(do $args))) and ($s == null or ($s | nu-check --debug))
} catch {|e| print --stderr $e.rendered; false }) }
code: (if $s != null { $s } else { {||
try { do --env $f ...(do $args) } catch {|e| if $e.exit_code? == null { print --stderr $e.rendered } }
} })
}
}
mut l = []
for k in ($h.env_change? | default {} | columns) {
for x in (do $flat ($h.env_change | get $k)) { $l = $l ++ [(do $wrap $x $k)] }
}
for x in (do $flat $h.pre_prompt?) { $l = $l ++ [(do $wrap $x null)] }
let d = $h.display_output?
$env.config.hooks.display_output = [{|| $env.config.hooks.display_output = $d }] ++ $l ++ [$run]
} {|| exec $p ...$a }
}`

// nuSupportsJobs runs the shell, as Rex does before it resumes a program in
// nushell, to check that it starts a program with its words unchanged,
// without expanding an argument such as *, both directly and from the
// prompt hooks the job uses.
func nuSupportsJobs(shell string) bool {
	fi, err := os.Stat(shell)
	if err != nil {
		return false
	}
	key := fmt.Sprint(shell, "\x00", fi.Size(), "\x00", fi.ModTime().UnixNano())
	nuChecked.Lock()
	defer nuChecked.Unlock()
	if ok, done := nuChecked.m[key]; done {
		return ok
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	probe := func(script, want string) bool {
		out, err := exec.CommandContext(ctx, shell, "--no-config-file", "--no-std-lib", "--commands", script,
			"--", "/bin/echo", "rex-nu-probe", "*").Output()
		return err == nil && string(bytes.TrimRight(out, "\n")) == want
	}
	ok := probe(nuCommand, "rex-nu-probe *") &&
		probe(nuHookProbe, "rex-nu-hook rex-nu-probe *")
	nuChecked.m[key] = ok
	return ok
}
