package config

import (
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"time"

	lua "github.com/yuin/gopher-lua"
)

// ExecOptions are rex.exec's and rex.exec.start's command and options,
// the same for init.lua and rex do.
type ExecOptions struct {
	Cmd                     *exec.Cmd
	Stdout, Stderr          lua.LValue
	OpenStdin, Detach, Text bool
	Timeout                 time.Duration
}

// CommandOptions reads rex.exec's or rex.exec.start's argv and options. A
// mistake is returned in Rex's words; an option Rex doesn't know is warned
// about with warn.
func CommandOptions(L *lua.LState, pos int, async bool, warn func(format string, a ...any)) (ExecOptions, error) {
	o := ExecOptions{Text: true, Stdout: lua.LNil, Stderr: lua.LNil}
	argv, ok := L.Get(pos).(*lua.LTable)
	if !ok {
		return o, fmt.Errorf("rex.exec: argv must be a table of strings, got %s", L.Get(pos).Type())
	}
	n, named := argv.Len(), false
	argv.ForEach(func(k, _ lua.LValue) {
		if i, ok := k.(lua.LNumber); !ok || float64(i) != float64(int(i)) || int(i) < 1 || int(i) > n {
			named = true
		}
	})
	for i := 1; i <= n && !named; i++ {
		named = argv.RawGetInt(i) == lua.LNil
	}
	if named {
		return o, errors.New("rex.exec: argv must be a list of strings, not a table with names")
	}
	if n == 0 {
		return o, errors.New("rex.exec: argv is empty, but it needs at least the program to run")
	}
	args := make([]string, n)
	for i := range args {
		switch v := argv.RawGetInt(i + 1); v.Type() {
		case lua.LTString, lua.LTNumber:
			args[i] = v.String()
		default:
			return o, fmt.Errorf("rex.exec: argv item %d must be a string, got %s", i+1, v.Type())
		}
	}
	o.Cmd = exec.Command(args[0], args[1:]...)
	if L.Get(pos+1) == lua.LNil {
		return o, nil
	}
	t, ok := L.Get(pos + 1).(*lua.LTable)
	if !ok {
		return o, fmt.Errorf("rex.exec: options must be a table, got %s", L.Get(pos+1).Type())
	}
	var env *lua.LTable
	var clearEnv bool
	var err error
	t.ForEach(func(k, v lua.LValue) {
		if err != nil {
			return
		}
		switch name := k.String(); name {
		case "cwd":
			s, ok := v.(lua.LString)
			if !ok {
				err = fmt.Errorf("rex.exec: cwd must be a string, got %s", v.Type())
				return
			}
			o.Cmd.Dir = string(s)
		case "clear_env", "text", "detach":
			b, ok := v.(lua.LBool)
			if !ok {
				err = fmt.Errorf("rex.exec: %s must be a boolean, got %s", name, v.Type())
				return
			}
			switch name {
			case "text":
				o.Text = bool(b)
			case "detach":
				if bool(b) && !async {
					err = errors.New("rex.exec: detach = true needs rex.exec.start, because rex.exec waits for the command")
					return
				}
				o.Detach = bool(b)
			case "clear_env":
				clearEnv = bool(b)
			}
		case "stdin":
			switch v := v.(type) {
			case lua.LString:
				o.Cmd.Stdin = strings.NewReader(string(v))
			case lua.LBool:
				o.OpenStdin = bool(v)
				if o.OpenStdin && !async {
					err = errors.New("rex.exec: stdin = true needs rex.exec.start, which can write to it")
				}
			default:
				err = fmt.Errorf("rex.exec: stdin must be a string or true, got %s", v.Type())
			}
		case "stdout", "stderr":
			switch v.Type() {
			case lua.LTBool:
			case lua.LTFunction:
				if !async {
					err = fmt.Errorf("rex.exec: %s = function needs rex.exec.start, because rex.exec returns the output only when the command exits", name)
					return
				}
			default:
				err = fmt.Errorf("rex.exec: %s must be true, false or a function, got %s", name, v.Type())
				return
			}
			if name == "stdout" {
				o.Stdout = v
			} else {
				o.Stderr = v
			}
		case "env":
			var ok bool
			if env, ok = v.(*lua.LTable); !ok {
				err = fmt.Errorf("rex.exec: env must be a table, got %s", v.Type())
			}
		case "timeout":
			n, ok := v.(lua.LNumber)
			switch {
			case !ok:
				err = fmt.Errorf("rex.exec: timeout must be a number, got %s", v.Type())
			case !(n > 0):
				err = fmt.Errorf("rex.exec: timeout must be more than zero, got %s", LuaNumber(float64(n)))
			case float64(n) < float64(math.MaxInt64)/float64(time.Second):
				o.Timeout = max(1, time.Duration(float64(n)*float64(time.Second)))
			}
		default:
			warn("rex.exec: option %q is not supported by this version of Rex and was ignored", name)
		}
	})
	if err == nil && (env != nil || clearEnv) {
		err = commandEnv(o.Cmd, env, clearEnv)
	}
	return o, err
}

func commandEnv(cmd *exec.Cmd, changes *lua.LTable, clearEnv bool) error {
	vars := map[string]string{}
	normalize := func(name string) string {
		if goruntime.GOOS == "windows" {
			return strings.ToUpper(name)
		}
		return name
	}
	if !clearEnv {
		for _, pair := range cmd.Environ() {
			key, value, _ := strings.Cut(pair, "=")
			vars[normalize(key)] = value
		}
	}
	var err error
	if changes != nil {
		changes.ForEach(func(k, v lua.LValue) {
			if err != nil {
				return
			}
			key, ok := k.(lua.LString)
			if !ok || key == "" || strings.ContainsAny(string(key), "=\x00") {
				err = fmt.Errorf("rex.exec: env key %s must be a variable name", k.String())
				return
			}
			name := normalize(string(key))
			switch v := v.(type) {
			case lua.LString, lua.LNumber:
				vars[name] = v.String()
			default:
				if v == lua.LFalse {
					delete(vars, name)
					return
				}
				err = fmt.Errorf("rex.exec: env %s must be a string, got %s", key, v.Type())
			}
		})
	}
	if err != nil {
		return err
	}
	cmd.Env = make([]string, 0, len(vars))
	for k, v := range vars {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	// exec.Command searches this process's environment. When the command specifies
	// its own PATH, resolve relative entries against the command's cwd instead.
	program := cmd.Args[0]
	if filepath.Base(program) == program {
		cmd.Err = fmt.Errorf("%s: %w", program, exec.ErrNotFound)
		for _, d := range filepath.SplitList(vars[normalize("PATH")]) {
			if !filepath.IsAbs(d) {
				d = filepath.Join(cmd.Dir, d)
			}
			dir, err := filepath.Abs(d)
			if err != nil {
				continue
			}
			if path, err := exec.LookPath(filepath.Join(dir, program)); err == nil {
				cmd.Path = path
				cmd.Err = nil
				break
			}
		}
	}
	return nil
}

// StartError reports a program that did not start as Rex does: its
// argv[0], then the missing working directory or the spawn failure.
func StartError(cmd *exec.Cmd, err error) error {
	if err == nil {
		return nil
	}
	if cmd.Dir != "" {
		if _, serr := os.Stat(cmd.Dir); serr != nil {
			return fmt.Errorf("%s: working directory: %w", cmd.Args[0], serr)
		}
	}
	var pe *os.PathError
	if errors.As(err, &pe) && pe.Op == "fork/exec" {
		return fmt.Errorf("%s: posix_spawn %s: %w", cmd.Args[0], pe.Path, pe.Err)
	}
	return err
}

// LuaNumber writes a number as Lua's tostring does.
func LuaNumber(x float64) string {
	switch {
	case math.IsNaN(x):
		return "nan"
	case math.IsInf(x, 1):
		return "inf"
	case math.IsInf(x, -1):
		return "-inf"
	}
	return lua.LNumber(x).String()
}
