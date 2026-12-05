package server

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// A resumed program runs as the first job of the terminal's interactive
// shell, after its startup files: a startup file the shell reads once
// takes the command from files it then removes. The command's arguments
// stay data; nothing builds shell source from them.

// shellKind is the family of a shell for starting a job in it, or "" for
// a shell a program can't be started through.
func shellKind(shell string) string {
	switch base := strings.TrimPrefix(filepath.Base(shell), "-"); base {
	case "zsh", "bash", "fish", "nu":
		return base
	case "sh", "ash", "dash", "ksh", "mksh", "oksh", "pdksh", "yash":
		return "sh"
	}
	return ""
}

const zshResumeJob = `\builtin \emulate zsh -o no_aliases -c '() {
  builtin local rex_dir=$ZDOTDIR
  if [[ -r $rex_dir/zdotdir ]]; then
    builtin export ZDOTDIR="$(<$rex_dir/zdotdir)"
  else
    builtin unset ZDOTDIR
  fi
  builtin typeset -ga __openrex_argv __openrex_env
  if [[ -o interactive && -r $rex_dir/argv ]]; then
    __openrex_argv=("${(@ps:\0:)$(<$rex_dir/argv)}")
    __openrex_argv[-1]=()
    if [[ -r $rex_dir/env ]]; then
      __openrex_env=("${(@ps:\0:)$(<$rex_dir/env)}")
      __openrex_env[-1]=()
    fi
  fi
  builtin command rm -rf -- $rex_dir 2>/dev/null
  if (( $#__openrex_argv )) && builtin zmodload zsh/sched 2>/dev/null; then
    builtin sched +0 __openrex_resume
  else
    builtin unset __openrex_argv __openrex_env
  fi
}'
__openrex_resume() {
  \builtin \unfunction __openrex_resume
  \builtin \local rex_v
  for rex_v in "${__openrex_env[@]}"; do \builtin \local -x "$rex_v"; done
  \builtin \set -- "${__openrex_argv[@]}"
  \builtin \unset __openrex_argv __openrex_env rex_v
  \command -- "$@"
}
[[ -r "${ZDOTDIR-$HOME}/.zshenv" ]] && \builtin \source "${ZDOTDIR-$HOME}/.zshenv"
`

const bashResumeJob = `[[ -r /etc/profile ]] && . /etc/profile
if [[ -r ~/.bash_profile ]]; then
  . ~/.bash_profile
elif [[ -r ~/.bash_login ]]; then
  . ~/.bash_login
elif [[ -r ~/.profile ]]; then
  . ~/.profile
fi
__openrex_d=${BASH_SOURCE[0]%/*}
__openrex_argv=() __openrex_env=()
if [[ -r $__openrex_d/argv ]]; then
  while IFS= builtin read -r -d '' __openrex_v; do __openrex_argv+=("$__openrex_v"); done < "$__openrex_d/argv"
fi
if [[ -r $__openrex_d/env ]]; then
  while IFS= builtin read -r -d '' __openrex_v; do __openrex_env+=("$__openrex_v"); done < "$__openrex_d/env"
fi
builtin command rm -rf -- "$__openrex_d" 2>/dev/null
builtin unset __openrex_d __openrex_v
__openrex_resume() {
  PROMPT_COMMAND=${PROMPT_COMMAND#__openrex_resume;}
  builtin unset -f __openrex_resume
  builtin local rex_v
  for rex_v in "${__openrex_env[@]}"; do builtin local -x "$rex_v"; done
  builtin set -- "${__openrex_argv[@]}"
  builtin unset __openrex_argv __openrex_env
  builtin command -- "$@"
}
if (( ${#__openrex_argv[@]} )); then
  PROMPT_COMMAND="__openrex_resume;${PROMPT_COMMAND-}"
else
  builtin unset -f __openrex_resume
  builtin unset __openrex_argv __openrex_env
fi
`

const shResumeJob = `__openrex_d=${ENV%/*}
if [ -r "$__openrex_d/envorig" ]; then
  IFS= read -r ENV < "$__openrex_d/envorig"
  export ENV
else
  unset ENV
fi
set --
if [ -r "$__openrex_d/argv" ]; then
  while IFS= read -r __openrex_v || [ -n "$__openrex_v" ]; do set -- "$@" "$__openrex_v"; done < "$__openrex_d/argv"
fi
__openrex_e=
if [ -r "$__openrex_d/env" ]; then
  __openrex_e=$(cat "$__openrex_d/env")
fi
command rm -rf -- "$__openrex_d" 2>/dev/null
unset __openrex_d __openrex_v
if [ -n "${ENV-}" ] && [ -r "$ENV" ]; then . "$ENV"; fi
if [ "$#" -gt 0 ]; then
  (
    while IFS= read -r __openrex_v; do [ -n "$__openrex_v" ] && export "$__openrex_v"; done <<__OPENREX_ENV__
$__openrex_e
__OPENREX_ENV__
    unset __openrex_e __openrex_v
    exec "$@"
  )
fi
unset __openrex_e
set --
`

const fishResumeJob = `set -l __openrex_d (builtin status dirname)
set -l __openrex_argv (string split0 < $__openrex_d/argv)
set -l __openrex_env
if test -r $__openrex_d/env
  set __openrex_env (string split0 < $__openrex_d/env)
end
command rm -rf -- $__openrex_d 2>/dev/null
if set -q __openrex_argv[1]
  if set -q __openrex_env[1]
    command env $__openrex_env $__openrex_argv
  else
    command $__openrex_argv
  end
end
`

func fishQuote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

// resumeJob prepares the files a shell reads to start argv as its first
// job. It returns the shell's arguments and the variables to set for it.
func resumeJob(dir, shell, kind string, argv []string, env map[string]string) (args []string, vars map[string]*string, err error) {
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	job, err := os.MkdirTemp(dir, "resume-job-")
	if err != nil {
		return nil, nil, err
	}
	sep := "\x00"
	if kind == "sh" {
		sep = "\n"
	}
	write := func(name, content string) {
		if err == nil {
			err = os.WriteFile(filepath.Join(job, name), []byte(content), 0o600)
		}
	}
	if kind != "nu" {
		write("argv", strings.Join(argv, sep)+sep)
	}
	if len(env) > 0 && kind != "nu" {
		var b strings.Builder
		names := make([]string, 0, len(env))
		for n := range env {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			if kind == "sh" && strings.ContainsAny(env[n], "\n") || strings.ContainsRune(env[n], 0) {
				continue
			}
			b.WriteString(n + "=" + env[n] + sep)
		}
		write("env", b.String())
	}
	vars = map[string]*string{}
	switch kind {
	case "zsh":
		if orig, ok := os.LookupEnv("ZDOTDIR"); ok {
			write("zdotdir", orig)
		}
		write(".zshenv", zshResumeJob)
		vars["ZDOTDIR"] = &job
	case "bash":
		write("rc", bashResumeJob)
		args = []string{"--rcfile", filepath.Join(job, "rc"), "-i"}
	case "sh":
		if orig, ok := os.LookupEnv("ENV"); ok {
			write("envorig", orig)
		}
		write("job.sh", shResumeJob)
		script := filepath.Join(job, "job.sh")
		vars["ENV"] = &script
	case "fish":
		write("job.fish", fishResumeJob)
		args = []string{"-C", "source " + fishQuote(filepath.Join(job, "job.fish"))}
	case "nu":
		if !nuSupportsJobs(shell) {
			err = errors.New("nushell can't start a job")
			break
		}
		write("job.nu", nuJob(job, argv, env))
		args = []string{"--execute", nuExecuteArg(filepath.Join(job, "job.nu"))}
	default:
		err = errors.New("shell can't start a job")
	}
	if err != nil {
		os.RemoveAll(job)
		return nil, nil, err
	}
	return args, vars, nil
}

// sweepResumeJobs removes the job files of a shell that never read them.
func sweepResumeJobs(dir string) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "resume-job-") {
			os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
}
