package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const fetchTimeout = 15 * time.Second

func runFetch(in *input) error {
	host, port, err := parseAddress(in.operands[0])
	if err != nil {
		return err
	}
	chain, err := fetchCertificates(host, port)
	if err != nil {
		return fmt.Errorf("cannot get a certificate from %s: %w", net.JoinHostPort(host, port), err)
	}
	path := in.value("file")
	if path != "" {
		var out []byte
		for _, cert := range chain {
			out = append(out, encodeCertificate(cert.Raw)...)
		}
		if err := os.WriteFile(path, out, 0o644); err != nil {
			return fmt.Errorf("cannot save the certificate: %w", err)
		}
	}
	if !in.on("noout") {
		fmt.Fprint(in.stdout, describeCertificate(chain[0], path))
	}
	if path != "" {
		fmt.Fprintf(in.stdout, "Saved the certificate to '%s'\n", path)
	}
	return nil
}

// parseAddress accepts https://host[:port][/path], host and host:port.
func parseAddress(text string) (host, port string, err error) {
	bad := func(reason string) (string, string, error) {
		return "", "", fmt.Errorf("invalid address %q: %s", text, reason)
	}
	full := text
	if scheme, _, found := strings.Cut(text, "://"); !found {
		if ip := net.ParseIP(text); ip != nil && strings.Contains(text, ":") {
			full = "[" + text + "]"
		}
		full = "https://" + full
	} else if !strings.EqualFold(scheme, "https") {
		return bad("only https is supported")
	}
	u, err := url.Parse(full)
	if err != nil {
		return bad("expected https://host/path, host or host:port")
	}
	host, port = u.Hostname(), u.Port()
	if host == "" || u.User != nil || strings.ContainsAny(host, " \t") {
		return bad("expected https://host/path, host or host:port")
	}
	if port == "" {
		port = "443"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return bad("the port must be between 1 and 65535")
	}
	return host, port, nil
}

// fetchCertificates performs a TLS handshake and returns the certificates the
// server sends, its own first. Trust is deliberately not checked: the connection only serves to
// look at the certificates, and nothing else is sent over it.
func fetchCertificates(host, port string) ([]*x509.Certificate, error) {
	var presented []*x509.Certificate
	var suites []uint16
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		suites = append(suites, s.ID)
	}
	dialer := &tls.Dialer{Config: &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10, // old servers are worth inspecting too
		CipherSuites:       suites,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("the server sent no certificate")
			}
			var chain []*x509.Certificate
			for _, der := range raw {
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					return err
				}
				chain = append(chain, cert)
			}
			presented = chain
			return nil
		},
	}}
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		// A server that insists on a client certificate refuses us only after
		// presenting its own, which is all that is needed here.
		var refused *net.OpError
		if presented != nil && errors.As(err, &refused) && refused.Op == "remote error" {
			return presented, nil
		}
		return nil, err
	}
	conn.Close()
	if presented == nil {
		return nil, errors.New("the server sent no certificate")
	}
	return presented, nil
}
