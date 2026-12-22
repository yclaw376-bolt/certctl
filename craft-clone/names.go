package main

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"net"
	"strings"
	"unicode"
	"unicode/utf8"
)

// subjectFields are the parts --subject accepts.
var subjectFields = map[string]asn1.ObjectIdentifier{
	"C":  {2, 5, 4, 6},
	"ST": {2, 5, 4, 8},
	"L":  {2, 5, 4, 7},
	"O":  {2, 5, 4, 10},
	"OU": {2, 5, 4, 11},
	"CN": {2, 5, 4, 3},
}

// shownFields adds names that only appear when reading other people's
// certificates.
var shownFields = map[string]string{
	"2.5.4.6":                    "C",
	"2.5.4.8":                    "ST",
	"2.5.4.7":                    "L",
	"2.5.4.10":                   "O",
	"2.5.4.11":                   "OU",
	"2.5.4.3":                    "CN",
	"2.5.4.4":                    "SN",
	"2.5.4.42":                   "GN",
	"2.5.4.5":                    "serialNumber",
	"2.5.4.9":                    "street",
	"2.5.4.12":                   "title",
	"2.5.4.15":                   "businessCategory",
	"2.5.4.17":                   "postalCode",
	"2.5.4.97":                   "organizationIdentifier",
	"1.2.840.113549.1.9.1":       "emailAddress",
	"0.9.2342.19200300.100.1.25": "DC",
	"0.9.2342.19200300.100.1.1":  "UID",
}

// parseSubject turns "C=KR/O=Any Corp/CN=any.com" into a name, keeping the
// order given. "\/" stands for a slash inside a value and "\\" for a backslash.
func parseSubject(text string) (pkix.RDNSequence, error) {
	if text == "" {
		return nil, nil
	}
	if !utf8.ValidString(text) {
		return nil, errors.New("invalid subject: not valid UTF-8 text")
	}
	parts, err := splitSubject(strings.TrimPrefix(text, "/"))
	if err != nil {
		return nil, err
	}
	var name pkix.RDNSequence
	seen := map[string]bool{}
	for _, part := range parts {
		key, value, found := strings.Cut(part, "=")
		key, value = strings.ToUpper(strings.TrimSpace(key)), strings.TrimSpace(value)
		if !found || key == "" || value == "" {
			return nil, fmt.Errorf("invalid subject: %q is not in the form NAME=value", part)
		}
		oid, known := subjectFields[key]
		if !known {
			return nil, fmt.Errorf("invalid subject: unknown part %q, use C, ST, L, O, OU or CN", key)
		}
		if strings.ContainsFunc(value, unicode.IsControl) {
			return nil, fmt.Errorf("invalid subject: %s contains a control character", key)
		}
		if key == "C" && !isCountryCode(value) {
			return nil, fmt.Errorf("invalid subject: C must be a two-letter country code, got %q", value)
		}
		if seen[key] && (key == "C" || key == "CN") {
			return nil, fmt.Errorf("invalid subject: %s is given more than once", key)
		}
		seen[key] = true
		name = append(name, pkix.RelativeDistinguishedNameSET{{Type: oid, Value: value}})
	}
	return name, nil
}

func splitSubject(text string) ([]string, error) {
	var parts []string
	var part strings.Builder
	escaped := false
	for _, r := range text {
		switch {
		case escaped:
			part.WriteRune(r)
			escaped = false
		case r == '\\':
			escaped = true
		case r == '/':
			parts = append(parts, part.String())
			part.Reset()
		default:
			part.WriteRune(r)
		}
	}
	if escaped {
		return nil, errors.New("invalid subject: it ends with an unfinished \\ escape")
	}
	return append(parts, part.String()), nil
}

func isCountryCode(s string) bool {
	if len(s) != 2 {
		return false
	}
	for _, c := range []byte(s) {
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') {
			return false
		}
	}
	return true
}

// formatName writes an encoded name the way --subject accepts it.
func formatName(raw []byte) string {
	var name pkix.RDNSequence
	if rest, err := asn1.Unmarshal(raw, &name); err != nil || len(rest) > 0 {
		return "(unreadable)"
	}
	if len(name) == 0 {
		return "(empty)"
	}
	var sets []string
	for _, set := range name {
		var attrs []string
		for _, a := range set {
			label, known := shownFields[a.Type.String()]
			if !known {
				label = a.Type.String()
			}
			value := strings.NewReplacer(`\`, `\\`, `/`, `\/`).Replace(fmt.Sprint(a.Value))
			attrs = append(attrs, label+"="+printable(value))
		}
		sets = append(sets, strings.Join(attrs, "+"))
	}
	return strings.Join(sets, "/")
}

// printable replaces characters that could disturb a terminal, because names in
// a certificate are chosen by whoever made it.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
}

// parseSANs splits a comma separated list into DNS names and IP addresses.
func parseSANs(text string) (dns []string, ips []net.IP, err error) {
	if strings.TrimSpace(text) == "" {
		return nil, nil, nil
	}
	for item := range strings.SplitSeq(text, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			return nil, nil, errors.New("invalid SAN list: it has an empty entry")
		}
		if ip := net.ParseIP(item); ip != nil {
			ips = append(ips, ip)
			continue
		}
		if !isDNSName(item) {
			return nil, nil, fmt.Errorf("invalid SAN %q: not a host name or an IP address", item)
		}
		dns = append(dns, item)
	}
	return dns, ips, nil
}

// isDNSName accepts host names, with "*" allowed as the whole first label.
func isDNSName(s string) bool {
	if len(s) > 253 {
		return false
	}
	for i, label := range strings.Split(s, ".") {
		if label == "*" && i == 0 && len(s) > 1 {
			continue
		}
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range []byte(label) {
			letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
			digit := c >= '0' && c <= '9'
			if !letter && !digit && c != '-' && c != '_' {
				return false
			}
		}
	}
	return true
}
