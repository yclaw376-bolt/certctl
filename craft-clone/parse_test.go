package main

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"slices"
	"strings"
	"testing"
)

func TestParseSubject(t *testing.T) {
	for in, want := range map[string]string{
		"C=KR/ST=Seoul/L=Gangnam/O=Any Corp/OU=Dev/CN=any.com":  "C=KR/ST=Seoul/L=Gangnam/O=Any Corp/OU=Dev/CN=any.com",
		"/C=KR/ST=Seoul/L=Gangnam/O=Any Corp/OU=Dev/CN=any.com": "C=KR/ST=Seoul/L=Gangnam/O=Any Corp/OU=Dev/CN=any.com",
		"CN=any.com/O=Any Corp":                                 "CN=any.com/O=Any Corp",
		"OU=One/OU=Two/CN=x":                                    "OU=One/OU=Two/CN=x",
		"O=주식회사 애니/CN=*.any.com":                                "O=주식회사 애니/CN=*.any.com",
		"CN=a=b":                                                "CN=a=b",
		`O=A\/B/CN=c\\d`:                                        `O=A\/B/CN=c\\d`,
	} {
		name, err := parseSubject(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		raw, err := asn1.Marshal(name)
		if err != nil {
			t.Fatal(err)
		}
		if got := formatName(raw); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
}

func TestParseSubjectRejects(t *testing.T) {
	for _, in := range []string{
		"/", "any.com", "CN", "CN=", "=any.com", "XX=1/CN=any.com", "C=KR//CN=any.com",
		"CN=any.com/", "C=KOR/CN=x", "C=K1/CN=x", "CN=a/CN=b", "C=KR/C=US", "CN=a\nb", `CN=a\`, "CN=\xff",
	} {
		if name, err := parseSubject(in); err == nil {
			t.Errorf("%q was accepted as %v", in, name)
		}
	}
}

func TestParseSANs(t *testing.T) {
	dns, ips, err := parseSANs("any.com, *.any.com,127.0.0.1,2001:db8::1,localhost")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"any.com", "*.any.com", "localhost"}; !slices.Equal(dns, want) {
		t.Errorf("DNS names %v, want %v", dns, want)
	}
	if len(ips) != 2 || ips[0].String() != "127.0.0.1" || ips[1].String() != "2001:db8::1" {
		t.Errorf("IP addresses %v", ips)
	}
	if dns, ips, err := parseSANs(""); err != nil || dns != nil || ips != nil {
		t.Errorf("empty list gave %v %v %v", dns, ips, err)
	}
	for _, in := range []string{"a,,b", "a,", "a b", "https://a", "a.*.com", "*", "a..b", "한글.com", "10.0.0.1/8"} {
		if _, _, err := parseSANs(in); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
}

func TestParseUsages(t *testing.T) {
	ku, err := parseKeyUsage(strings.Join(keyUsageNames(), ","))
	if err != nil || ku != 1<<9-1 {
		t.Errorf("all key usages gave %b, %v", ku, err)
	}
	eku, err := parseExtKeyUsage(strings.Join(extKeyUsageNames(), ", "))
	if err != nil || len(eku) != 14 {
		t.Errorf("all extended key usages gave %v, %v", eku, err)
	}
	if ku, err := parseKeyUsage("crlsign"); err != nil || ku != x509.KeyUsageCRLSign {
		t.Errorf("letter case matters: %v %v", ku, err)
	}
	if eku, err := parseExtKeyUsage("serverAuth,serverAuth"); err != nil || len(eku) != 1 {
		t.Errorf("a repeated usage gave %v, %v", eku, err)
	}
	for _, in := range []string{"serverAuth", "nope", "digitalSignature,,cRLSign"} {
		if _, err := parseKeyUsage(in); err == nil {
			t.Errorf("key usage %q was accepted", in)
		}
	}
	for _, in := range []string{"cRLSign", "nope", "serverAuth,"} {
		if _, err := parseExtKeyUsage(in); err == nil {
			t.Errorf("extended key usage %q was accepted", in)
		}
	}
}

func TestParseAddress(t *testing.T) {
	for in, want := range map[string][2]string{
		"https://any.com/a/b?c": {"any.com", "443"},
		"https://any.com:8443/": {"any.com", "8443"},
		"HTTPS://any.com":       {"any.com", "443"},
		"any.com":               {"any.com", "443"},
		"any.com:8443":          {"any.com", "8443"},
		"127.0.0.1:1":           {"127.0.0.1", "1"},
		"[::1]:444":             {"::1", "444"},
		"::1":                   {"::1", "443"},
	} {
		host, port, err := parseAddress(in)
		if err != nil || host != want[0] || port != want[1] {
			t.Errorf("%q gave %q %q %v", in, host, port, err)
		}
	}
	for _, in := range []string{"", "http://any.com", "ftp://x", "https://", "any.com:x", "any.com:0", "any.com:70000", "a b", "u@any.com"} {
		if host, port, err := parseAddress(in); err == nil {
			t.Errorf("%q was accepted as %q %q", in, host, port)
		}
	}
}

func TestFlagForms(t *testing.T) {
	cmd := findCommand("fetch")
	for _, args := range [][]string{
		{"any.com", "--file", "a.crt", "--noout"},
		{"--noout", "--file=a.crt", "any.com"},
		{"--noout=true", "--file=a.crt", "--", "any.com"},
	} {
		in, err := parseArgs(cmd, args)
		if err != nil {
			t.Errorf("%v: %v", args, err)
			continue
		}
		if in.value("file") != "a.crt" || !in.on("noout") || !slices.Equal(in.operands, []string{"any.com"}) {
			t.Errorf("%v gave %+v", args, in)
		}
	}
	for _, args := range [][]string{
		{}, {"a", "b"}, {"a", "--file"}, {"a", "--file", "--noout"}, {"a", "--nope"}, {"a", "-file", "x"}, {"a", "--noout=maybe"},
	} {
		if _, err := parseArgs(cmd, args); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
}

func TestPrintableHidesTerminalCodes(t *testing.T) {
	if got := printable("a\x1b[31mb\u202ec"); strings.ContainsAny(got, "\x1b\u202e") {
		t.Errorf("control characters survived: %q", got)
	}
}

func TestSerialFormat(t *testing.T) {
	for range 50 {
		n, err := newSerial()
		if err != nil || n.Sign() <= 0 || n.BitLen() > 127 {
			t.Fatalf("bad serial %v, %v", n, err)
		}
	}
	if got := colonHex([]byte{0x0a, 0xff, 0}); got != "0A:FF:00" {
		t.Errorf("got %q", got)
	}
}

func TestAlignRows(t *testing.T) {
	got := []byte(alignRows([]row{{"A", "1"}, {"Long", "2"}}))
	if !bytes.Equal(got, []byte("A:    1\nLong: 2\n")) {
		t.Errorf("got %q", got)
	}
}
