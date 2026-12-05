package server

import (
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/lockwo/openrex/internal/resume"
)

// resumer is what a terminal needs to keep Program Resume records.
type resumer struct {
	store *resume.Store
	rules func() *resume.Policy
}

func (s *Server) resumer() resumer {
	return resumer{s.resume, s.resumePolicy}
}

// resumePolicy is the trust rules of the last load of init.lua that ran
// to its end, or of the first load while none has. Without any load it is
// nil, which trusts nothing.
func (s *Server) resumePolicy() *resume.Policy {
	s.cfg.mu.Lock()
	st := s.cfg.good
	s.cfg.mu.Unlock()
	if st == nil {
		return nil
	}
	return st.ResumeRules()
}

// resumeRulesChanged applies new trust rules to every terminal's records.
func (s *Server) resumeRulesChanged() {
	s.mu.RLock()
	live := make([]*terminal, 0, len(s.live))
	for _, t := range s.live {
		live = append(live, t)
	}
	s.mu.RUnlock()
	for _, t := range live {
		t.resume.Recheck()
	}
}

// plainShell is how a terminal starts the account's shell: as a login
// shell, through login(1) on macOS. args follow the shell's name.
func plainShell(shell, name string, args []string) (argv []string, program string) {
	if shell == "" {
		shell = defaultShell()
	}
	if runtime.GOOS == "windows" {
		return append([]string{shell}, args...), ""
	}
	if name == "" {
		name = "-" + filepath.Base(shell)
	}
	return shellCommand(shell, name, args)
}

func checkSaved(pol *resume.Policy, saved *resume.Saved) resume.Verdict {
	if saved.Detected {
		return pol.CheckSavedDetected(saved.Rule, saved.Command, saved.CWD)
	}
	return pol.CheckSaved(saved.Command, saved.CWD)
}

// restoreTerminal starts a restored block: the program it saved, when the
// rules in force still trust it, or else the account's shell.
func (s *Server) restoreTerminal(id ids, b *block) (*terminal, error) {
	saved, taken := s.resume.Take(b.ID)
	if taken == resume.Nothing {
		return b.spawnRestart(id, s.resumer())
	}
	reason, trustReason, rule := "", "", ""
	shell := b.Shell
	if shell == "" {
		shell = defaultShell()
	}
	kind := shellKind(shell)
	switch taken {
	case resume.Off:
		reason = "program_resume_off"
	case resume.Unknown:
		reason = "unknown_source"
	case resume.Tried:
		reason = "already_tried"
	default:
		if pol := s.resumePolicy(); pol == nil || pol.Incomplete {
			reason = "settings_incomplete"
		} else if v := checkSaved(pol, saved); !v.Trusted {
			reason, trustReason, rule = "not_trusted", v.Reason, v.Rule
		} else if fi, err := os.Stat(saved.CWD); saved.CWDFromKey && (err != nil || !fi.IsDir()) {
			reason = "dir_gone"
		} else if kind == "" || runtime.GOOS == "windows" {
			reason = "shell_unsupported"
		}
	}
	if reason == "" {
		cwd := saved.CWD
		if fi, err := os.Stat(cwd); err != nil || !fi.IsDir() {
			cwd = b.CWD
		}
		name := ""
		if kind == "bash" {
			// A login bash ignores --rcfile; the job's file reads the
			// login files itself.
			name = "bash"
		}
		args, vars, err := resumeJob(filepath.Join(filepath.Dir(s.path), "resume-jobs"), shell, kind, saved.Command, saved.Env)
		if err == nil {
			argv, program := plainShell(shell, name, args)
			var t *terminal
			if t, err = spawn(id, argv, cwd, program, s.resumer(), vars, b.size()); err == nil {
				t.mu.Lock()
				t.theme = b.theme()
				t.mu.Unlock()
				logArgs := []any{"program", saved.Program, "rule", saved.Rule, "shell", filepath.Base(shell), "shell_kind", kind, "job", true}
				if len(saved.Env) > 0 {
					names := slices.Sorted(maps.Keys(saved.Env))
					logArgs = append(logArgs, "env", strings.Join(names, ","))
				}
				slog.Info("terminal: resuming saved program", logArgs...)
				return t, nil
			}
		}
		reason = "shell_unsupported"
	}
	program := ""
	if saved != nil {
		program = saved.Program
	}
	args := []any{"program", program, "reason", reason}
	if reason == "not_trusted" {
		args = append(args, "trust_reason", trustReason, "rule", rule)
	}
	slog.Info("terminal: not resuming saved program, starting a shell", args...)
	s.resume.Discard(b.ID)
	return b.spawnRestart(id, s.resumer())
}
