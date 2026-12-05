do --env {|d, n, a, line|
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
} "\u{2f}jobs\u{2f}resume\u{2d}job\u{2d}1" "claude" ["\u{2d}\u{2d}resume", "015d3962\u{2d}6f9e\u{2d}45c3\u{2d}92bc\u{2d}c7cef5068215"] "\u{5e}claude\u{20}\u{2d}\u{2d}resume\u{20}015d3962\u{2d}6f9e\u{2d}45c3\u{2d}92bc\u{2d}c7cef5068215"
