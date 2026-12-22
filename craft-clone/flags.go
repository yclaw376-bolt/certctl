package main

import (
	"fmt"
	"io"
	"strconv"
	"strings"
)

// flagSpec describes one flag of a command.
type flagSpec struct {
	name     string
	isSwitch bool   // true for flags that take no value
	hint     string // what the value looks like, for the help text
	preset   string // value used when the flag is absent
	about    string
}

// input is a parsed command line together with the streams to use.
type input struct {
	values   map[string]string
	switches map[string]bool
	operands []string
	help     bool

	stdin  io.Reader
	stdout io.Writer
}

func (in *input) value(name string) string { return in.values[name] }
func (in *input) on(name string) bool      { return in.switches[name] }

// number reads a whole-number flag and checks its range.
func (in *input) number(name string, low, high int) (int, error) {
	n, err := strconv.Atoi(in.values[name])
	if err != nil {
		return 0, fmt.Errorf("--%s must be a whole number, got %q", name, in.values[name])
	}
	if n < low || n > high {
		return 0, fmt.Errorf("--%s must be between %d and %d, got %d", name, low, high, n)
	}
	return n, nil
}

// parseArgs accepts "--name value", "--name=value", bare switches and
// operands in any order. A lone "--" ends the flags.
func parseArgs(cmd *command, args []string) (*input, error) {
	in := &input{values: map[string]string{}, switches: map[string]bool{}}
	for _, f := range cmd.flags {
		if !f.isSwitch {
			in.values[f.name] = f.preset
		}
	}
	if len(args) > 0 && args[0] == "help" {
		in.help = true
		return in, nil
	}

	flagsDone := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case flagsDone || arg == "-" || !strings.HasPrefix(arg, "-"):
			in.operands = append(in.operands, arg)
			continue
		case arg == "--":
			flagsDone = true
			continue
		case arg == "-h" || arg == "--help":
			in.help = true
			return in, nil
		}

		name, value, hasValue := strings.Cut(strings.TrimPrefix(arg, "--"), "=")
		spec := cmd.flag(name)
		if spec == nil || !strings.HasPrefix(arg, "--") {
			shown, _, _ := strings.Cut(arg, "=")
			return nil, fmt.Errorf("unknown flag %s, run \"certctl %s --help\" for the list", shown, cmd.name)
		}
		if spec.isSwitch {
			on := true
			if hasValue {
				var err error
				if on, err = strconv.ParseBool(value); err != nil {
					return nil, fmt.Errorf("--%s takes true or false, got %q", name, value)
				}
			}
			in.switches[name] = on
			continue
		}
		if !hasValue {
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
				return nil, fmt.Errorf("flag --%s needs a value", name)
			}
			i++
			value = args[i]
		}
		in.values[name] = value
	}

	if len(in.operands) > 0 && cmd.operand == "" {
		return nil, fmt.Errorf("unexpected argument %q", in.operands[0])
	}
	if cmd.operand != "" && len(in.operands) != 1 {
		return nil, fmt.Errorf("%s needs exactly one %s, got %d", cmd.name, cmd.operand, len(in.operands))
	}
	return in, nil
}
