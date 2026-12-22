// Command certctl creates, signs, inspects and checks X.509 certificates.
//
// It is an independent implementation that uses only the Go standard library.
package main

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// Set at build time:
//
//	go build -ldflags "-X main.buildCommit=abc1234 -X main.buildVersion=1.0.0"
var (
	buildCommit  = "unknown"
	buildVersion = "dev"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run executes one command line and returns the process exit code.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	code, err := dispatch(args, stdin, stdout, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	return code
}

func dispatch(args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	if len(args) == 0 {
		writeProgramHelp(stdout)
		return 0, nil
	}

	first, rest := args[0], args[1:]
	if value, ok := strings.CutPrefix(first, "--screenshot="); ok {
		return screenshot(value, rest, stdin)
	}
	if first == "--screenshot" {
		if len(rest) == 0 {
			return 1, fmt.Errorf("flag --screenshot needs a file name")
		}
		return screenshot(rest[0], rest[1:], stdin)
	}

	if isHelpWord(first) {
		if len(rest) == 0 || isHelpWord(rest[0]) {
			writeProgramHelp(stdout)
			return 0, nil
		}
		first, rest = rest[0], []string{"--help"}
	}

	cmd := findCommand(first)
	if cmd == nil {
		return 1, fmt.Errorf("unknown command %q, run \"certctl help\" for the list", first)
	}
	in, err := parseArgs(cmd, rest)
	if err != nil {
		return 1, err
	}
	if in.help {
		writeCommandHelp(stdout, cmd)
		return 0, nil
	}
	in.stdin, in.stdout = stdin, stdout
	if err := cmd.run(in); err != nil {
		return 1, err
	}
	return 0, nil
}

func isHelpWord(s string) bool {
	return s == "help" || s == "-h" || s == "--help"
}
