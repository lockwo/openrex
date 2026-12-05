package server

// The scripts Rex starts a command through a shell with, by the shell's
// kind. Each runs its arguments ($1 on) as the command, after the shell
// read its startup files: the login ones with -l, the interactive ones
// with -i. They are Rex's own, byte for byte.
const (
	bashCommand            = `\exec -- "$@"`
	bashInteractiveCommand = `\builtin \set +m; rex_a=; \builtin \shopt -q expand_aliases && rex_a=1; \builtin \shopt -u expand_aliases; \eval 'rex_hooks() { case $rex_a in 1) builtin shopt -s expand_aliases;; esac; builtin unset rex_a; local rex_c; for rex_c in ${PROMPT_COMMAND[@]+"${PROMPT_COMMAND[@]}"}; do builtin trap : INT; builtin eval "$rex_c"; (( BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] >= 501 )) || break; done; }; rex_hooks; builtin unset -f rex_hooks' || :; \trap - INT; \exec -- "$@"`
	zshCommand             = `\builtin \unsetopt posix_builtins; \exec \command -- "$@"`
	zshInteractiveCommand  = `\builtin \set +m; rex_a=${options[aliases]}; \builtin \unsetopt aliases; \builtin \eval '() { [[ $rex_a = on ]] && \builtin \setopt aliases; \builtin \unset rex_a; local rex_f; for rex_f in precmd "${precmd_functions[@]-}"; do \builtin \trap : INT; (( ${+functions[$rex_f]} )) && "$rex_f"; done; }' || :; \builtin \trap - INT; \builtin \unsetopt posix_builtins; \exec \command -- "$@"`
	fishCommand            = `exec $argv`
	fishInteractiveCommand = `set -l argv $argv; builtin functions --erase __fish_on_interactive; builtin emit fish_prompt
exec $argv`
	pdkshCommand = `\command \unalias -- "$1" 2>/dev/null || :; rex_p=$(\command \whence -p -- "$1") || rex_p=; case $1 in -*) ;; *) case $rex_p in "$(\command \whence -- "$1")") \exec "$@";; esac;; esac; case $rex_p in '') \command \print -ru2 -- "$0: $1: not found"; \exit 127;; esac; \shift; \exec "$rex_p" "$@"`
	kshCommand   = `case ${KSH_VERSION-} in 'Version '*) \exec -- "$@";; *'MIRBSD KSH'*|*'LEGACY KSH'*) \set -o posix; \exec -- "$@";; esac; ` + pdkshCommand
	mkshCommand  = `\set -o posix; \exec -- "$@"`
	shCommand    = `case $1 in -*) rex_n=$1; \shift; rex_p=$PATH:; while \[ -n "$rex_p" ]; do rex_d=${rex_p%%:*}; rex_d=${rex_d:-.}; rex_p=${rex_p#*:}; if \[ -f "$rex_d/$rex_n" ] && \[ -x "$rex_d/$rex_n" ]; then \exec "$rex_d/$rex_n" "$@"; fi; done; \command printf '%s: %s: not found\n' "$0" "$rex_n" >&2; \exit 127;; esac; \exec "$@"`
	dashCommand  = `\exec "$@"`
	nuCommand    = `def --wrapped main [_, p: string, ...a: string] { exec $p ...$a }`
)
