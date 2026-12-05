package script

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const scriptUsage = `usage: openrex do [-s SESSION | --all] [-b BLOCK] [-e CODE | SCRIPT | ACTION] [key=value ...]
       --args JSON|@FILE|-   pass a JSON object instead of key=value pairs
       -a, --action NAME    run a script-defined action
       --for DURATION       stop the event loop after this interval
       --fail-fast          exit on handler or timer error
       --json               indent the result`

const doHelp = `Perform an action or run a Lua script.

You can run

- a custom action defined using rex.action from your init.lua.

- an action provided by a client. These will contain a dot. Use the -C flag (or
  REX_CLIENT) to target the specific client.

- a block method. These start with a block creator's name such as
  com.superlogical.terminal.pwd. Run "openrex actions" to list them.

- a lua script by providing its path. (Or use - to read the script from stdin,
  or -e to provide code directly.)

You can provide arguments to actions and scripts. Arguments are KEY=VALUE pairs.
Use --args to pass a JSON object instead, or @FILE to read one, or - for stdin.
A script reads its arguments from rex.args. Each value's type comes from how it
is written: n=2 is a number and name=x is a string.

Examples:
  openrex do dev_layout branch=main
  openrex -C studio do pane.split direction=right
  openrex do ./layout.lua branch=main
  openrex do - < script.lua
  openrex do -e 'return rex.call("session.list")' --json
  openrex do notify.lua --args '{"title":"done"}'
  openrex do watch.lua --all --for 10m

Usage:
  openrex do (ACTION | SCRIPT | -e CODE) [KEY=VALUE...] [flags]

Options:
      --args JSON        pass the arguments as a JSON object (@FILE, or - for stdin)
  -s, --session SESSION  use session SESSION
  -b, --block BLOCK      apply the action to BLOCK (default: the focused block)
      --origin ORIGIN    report the origin as ORIGIN: key, palette, api, or cli (default cli)
  -e, --eval CODE        run CODE as a Lua script
  -a, --action NAME      run the action NAME that the script defines
      --all              listen for events from every session
      --for DURATION     stop listening for events after DURATION
      --fail-fast        exit at the first rex.on handler that fails
      --json             print the result as JSON
  -h, --help             help for do`

type options struct {
	name, code, session, block, action, origin string
	all, pretty, failFast, help                bool
	duration                                   time.Duration
	args                                       object
	// pairs are the KEY=VALUE arguments as written, which an action's
	// schema types.
	pairs [][2]string
}

func parseOptions(argv []string, stdin io.Reader) (options, error) {
	o := options{args: object{}, origin: "cli"}
	var inline, jsonSet, positional bool
	var raw string
	var operands []string
	for len(argv) > 0 {
		a := argv[0]
		argv = argv[1:]
		if a == "--" && !positional {
			positional = true
			continue
		}
		if positional || a == "-" || !strings.HasPrefix(a, "-") {
			operands = append(operands, a)
			continue
		}
		k, v, has := strings.Cut(a, "=")
		switch k {
		case "-h", "--help":
			o.help = true
			return o, nil
		case "--all", "--json", "--fail-fast":
			if has {
				return o, fmt.Errorf("unexpected value for %s", k)
			}
			switch k {
			case "--all":
				o.all = true
			case "--json":
				o.pretty = true
			default:
				o.failFast = true
			}
			continue
		case "--args", "-e", "--eval", "-s", "--session", "-b", "--block", "--for", "-a", "--action", "--origin":
		default:
			return o, fmt.Errorf("unknown flag: %s", k)
		}
		if !has {
			if len(argv) == 0 {
				return o, fmt.Errorf("%s requires a value", k)
			}
			v = argv[0]
			argv = argv[1:]
		}
		switch k {
		case "-e", "--eval":
			inline = true
			o.code = v
			o.name = "-e"
		case "--args":
			raw = v
			jsonSet = true
		case "-s", "--session":
			o.session = v
		case "-b", "--block":
			o.block = v
		case "-a", "--action":
			o.action = v
		case "--origin":
			switch v {
			case "key", "palette", "api", "cli":
				o.origin = v
			default:
				return o, fmt.Errorf("--origin must be key, palette, api, or cli, not %q", v)
			}
		case "--for":
			var err error
			o.duration, err = time.ParseDuration(v)
			if err != nil || o.duration < 0 {
				return o, fmt.Errorf("invalid --for duration: %q", v)
			}
		}
	}
	if o.all && o.session != "" {
		return o, errors.New("use --all or --session, not both")
	}
	if inline && o.action != "" {
		return o, errors.New("--action needs a script file")
	}
	if !inline {
		if len(operands) == 0 {
			return o, errors.New(scriptUsage)
		}
		o.name = operands[0]
		operands = operands[1:]
	}
	if jsonSet {
		if len(operands) > 0 {
			return o, errors.New("use --args or KEY=VALUE, not both")
		}
		var r io.Reader = strings.NewReader(raw)
		switch {
		case raw == "-":
			if o.name == "-" || stdin == nil {
				return o, errors.New("stdin unavailable for --args")
			}
			r = stdin
		case strings.HasPrefix(raw, "@"):
			f, err := os.Open(raw[1:])
			if err != nil {
				return o, err
			}
			defer f.Close()
			r = f
		}
		dec := json.NewDecoder(r)
		if dec.Decode(&o.args) != nil || o.args == nil || dec.Decode(new(any)) != io.EOF {
			return o, errors.New("--args requires one JSON object")
		}
		return o, nil
	}
	for _, a := range operands {
		k, v, ok := strings.Cut(a, "=")
		if !ok || k == "" {
			return o, fmt.Errorf("argument %q must be written KEY=VALUE", a)
		}
		o.pairs = append(o.pairs, [2]string{k, v})
		if _, ok := o.args[k]; ok {
			return o, fmt.Errorf("argument %q is given more than once", k)
		}
		var x any = v
		trimmed := strings.TrimSpace(v)
		if v == "true" || v == "false" || v == "null" || (trimmed != "" && strings.ContainsRune("{[-0123456789", rune(trimmed[0]))) {
			if err := json.Unmarshal([]byte(v), &x); err != nil {
				x = v
			}
		}
		o.args[k] = x
	}
	return o, nil
}
