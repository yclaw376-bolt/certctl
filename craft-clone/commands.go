package main

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
)

type command struct {
	name     string
	aliases  []string
	operand  string // description of the single positional argument, if any
	summary  string
	details  string
	flags    []flagSpec
	examples []string
	run      func(*input) error
}

func (c *command) flag(name string) *flagSpec {
	for i := range c.flags {
		if c.flags[i].name == name {
			return &c.flags[i]
		}
	}
	return nil
}

func commandList() []*command {
	return []*command{
		{
			name:    "genca",
			aliases: []string{"generate-ca", "create-ca"},
			summary: "Make a root CA: a new RSA key and a certificate it signs itself",
			details: "The certificate may sign other certificates and revocation lists unless\n--nodefault is given. Existing output files are replaced.",
			flags:   selfSignedFlags("certificate and CRL signing"),
			examples: []string{
				`certctl genca --subject "C=KR/O=Any Corp/CN=Any Root CA" --days 3650 --key ca.key --cert ca.crt`,
			},
			run: func(in *input) error { return runSelfSigned(in, true) },
		},
		{
			name:    "generate",
			aliases: []string{"create", "gen"},
			summary: "Make a self-signed certificate for a server or client",
			details: "Suits test servers that need no CA behind them. Existing output files are\nreplaced.",
			flags:   selfSignedFlags("signatures, key encipherment, server and client authentication"),
			examples: []string{
				`certctl generate --subject "O=Any Corp/CN=any.com" --san "any.com,*.any.com,127.0.0.1"`,
			},
			run: func(in *input) error { return runSelfSigned(in, false) },
		},
		{
			name:    "sign",
			summary: "Make a new key and a certificate issued by your CA",
			details: "Usages you list replace the usual ones for that list. Add --is-ca to issue an\nintermediate CA. Existing output files are replaced.",
			flags: []flagSpec{
				{name: "ca-key", hint: "file", about: "private key of the issuing CA (required)"},
				{name: "ca-cert", hint: "file", about: "certificate of the issuing CA (required)"},
				{name: "is-ca", isSwitch: true, about: "issue a CA certificate instead of a leaf"},
				subjectFlag, sanFlag,
				{name: "usage", hint: "list", about: "key usages, comma separated"},
				{name: "extusage", hint: "list", about: "extended key usages, comma separated"},
				daysFlag, sizeFlag,
				{name: "key", hint: "file", preset: "certctl-signed.key", about: "where to write the new private key"},
				{name: "cert", hint: "file", preset: "certctl-signed.crt", about: "where to write the new certificate"},
			},
			examples: []string{
				`certctl sign --ca-key ca.key --ca-cert ca.crt --subject "CN=any.com" --san any.com`,
				`certctl sign --is-ca --ca-key ca.key --ca-cert ca.crt --subject "CN=Any Issuing CA"`,
			},
			run: runSign,
		},
		{
			name:    "show",
			operand: "file (or - for standard input)",
			summary: "Describe a certificate or a signing request stored as PEM",
			details: "Every certificate and request found in the input is described in turn.",
			examples: []string{
				`certctl show certctl.crt`,
				`certctl show - < request.csr`,
			},
			run: runShow,
		},
		{
			name:    "fetch",
			operand: "address (https://host/path, host or host:port)",
			summary: "Get the certificate a TLS server presents",
			details: "Port 443 is assumed when none is given. The certificate is shown whether or not\nit is trusted, so seeing one here says nothing about its trustworthiness.",
			flags: []flagSpec{
				{name: "file", hint: "file", about: "also save the certificate as PEM"},
				{name: "noout", isSwitch: true, about: "do not describe the certificate"},
			},
			examples: []string{
				`certctl fetch any.com:8443`,
				`certctl fetch https://any.com/ --file any.crt --noout`,
			},
			run: runFetch,
		},
		{
			name:    "verify",
			summary: "Check a certificate against its private key, its CA, or both",
			details: "Only the match itself is checked: dates, names and revocation are not.",
			flags: []flagSpec{
				{name: "cert", hint: "file", about: "certificate to check (required)"},
				{name: "key", hint: "file", about: "private key that should belong to it"},
				{name: "ca", hint: "file", about: "CA certificate that should have signed it"},
			},
			examples: []string{
				`certctl verify --cert certctl-signed.crt --key certctl-signed.key --ca ca.crt`,
			},
			run: runVerify,
		},
		{
			name:    "version",
			summary: "Tell which build this is",
			run: func(in *input) error {
				fmt.Fprintf(in.stdout, "Build commit:  %s\nBuild version: %s\n", buildCommit, buildVersion)
				return nil
			},
		},
	}
}

var (
	subjectFlag = flagSpec{name: "subject", hint: "name", about: `owner, such as "C=KR/ST=Seoul/O=Any Corp/CN=any.com"`}
	sanFlag     = flagSpec{name: "san", hint: "list", about: "host names and IP addresses, comma separated"}
	daysFlag    = flagSpec{name: "days", hint: "number", preset: "365", about: "how long it stays valid"}
	sizeFlag    = flagSpec{name: "size", hint: "bits", preset: "2048", about: "RSA key length, 1024 to 16384"}
)

func selfSignedFlags(usual string) []flagSpec {
	return []flagSpec{
		subjectFlag, sanFlag,
		{name: "ku", hint: "list", about: "key usages to add, comma separated"},
		{name: "eku", hint: "list", about: "extended key usages to add, comma separated"},
		{name: "nodefault", isSwitch: true, about: "leave out the usual usages (" + usual + ")"},
		daysFlag, sizeFlag,
		{name: "key", hint: "file", preset: "certctl.key", about: "where to write the private key"},
		{name: "cert", hint: "file", preset: "certctl.crt", about: "where to write the certificate"},
	}
}

func findCommand(name string) *command {
	for _, c := range commandList() {
		if c.name == name || slices.Contains(c.aliases, name) {
			return c
		}
	}
	return nil
}

func writeProgramHelp(w io.Writer) {
	fmt.Fprint(w, "certctl - make, sign, read and check certificates\n\nUsage:\n  certctl <command> [flags]\n\nCommands:\n")
	table := tabwriter.NewWriter(w, 0, 0, 3, ' ', 0)
	for _, c := range commandList() {
		fmt.Fprintf(table, "  %s\t%s\n", c.name, c.summary)
	}
	fmt.Fprint(table, "  help\tExplain the program or one command\n")
	table.Flush()
	fmt.Fprint(w, "\nOther names:\n")
	for _, c := range commandList() {
		if len(c.aliases) > 0 {
			fmt.Fprintf(w, "  %s = %s\n", c.name, strings.Join(c.aliases, ", "))
		}
	}
	fmt.Fprint(w, "\nWrite flags as --name value or --name=value.\nRun \"certctl <command> --help\" to see what a command accepts.\n")
}

func writeCommandHelp(w io.Writer, c *command) {
	usage := "certctl " + c.name
	if c.operand != "" {
		word, _, _ := strings.Cut(c.operand, " ")
		usage += " <" + word + ">"
	}
	if len(c.flags) > 0 {
		usage += " [flags]"
	}
	fmt.Fprintf(w, "%s\n\nUsage:\n  %s\n", c.summary, usage)
	if c.operand != "" {
		fmt.Fprintf(w, "  where the argument is a %s\n", c.operand)
	}
	if len(c.aliases) > 0 {
		fmt.Fprintf(w, "\nOther names: %s\n", strings.Join(c.aliases, ", "))
	}
	if c.details != "" {
		fmt.Fprintf(w, "\n%s\n", c.details)
	}
	if len(c.flags) > 0 {
		fmt.Fprint(w, "\nFlags:\n")
		table := tabwriter.NewWriter(w, 0, 0, 3, ' ', 0)
		for _, f := range c.flags {
			label := "--" + f.name
			if f.hint != "" {
				label += " <" + f.hint + ">"
			}
			about := f.about
			if f.preset != "" {
				about += " (default " + f.preset + ")"
			}
			fmt.Fprintf(table, "  %s\t%s\n", label, about)
		}
		table.Flush()
	}
	if c.flag("ku") != nil || c.flag("usage") != nil {
		fmt.Fprintf(w, "\nKey usages:\n%s\nExtended key usages:\n%s", wrapNames(keyUsageNames()), wrapNames(extKeyUsageNames()))
	}
	if len(c.examples) > 0 {
		fmt.Fprint(w, "\nExamples:\n")
		for _, e := range c.examples {
			fmt.Fprintf(w, "  %s\n", e)
		}
	}
}

// wrapNames lays names out in indented lines of at most about 80 columns.
func wrapNames(names []string) string {
	var out strings.Builder
	line := " "
	for i, name := range names {
		if i < len(names)-1 {
			name += ","
		}
		if len(line)+1+len(name) > 80 {
			out.WriteString(line + "\n")
			line = " "
		}
		line += " " + name
	}
	out.WriteString(line + "\n")
	return out.String()
}
