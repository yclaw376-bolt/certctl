package main

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

var (
	oidBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidAuthorityKeyID   = asn1.ObjectIdentifier{2, 5, 29, 35}
)

func runShow(in *input) error {
	path := in.operands[0]
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(in.stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return err
	}

	shown := 0
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		var text string
		switch block.Type {
		case "CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return fmt.Errorf("cannot read the certificate: %w", err)
			}
			text = describeCertificate(cert, path)
		case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
			request, err := x509.ParseCertificateRequest(block.Bytes)
			if err != nil {
				return fmt.Errorf("cannot read the certificate signing request: %w", err)
			}
			text = describeRequest(request, path)
		default:
			continue
		}
		if shown > 0 {
			fmt.Fprintln(in.stdout)
		}
		fmt.Fprint(in.stdout, text)
		shown++
	}
	if shown == 0 {
		return errors.New("no PEM certificate or certificate signing request found in the input")
	}
	return nil
}

type row struct{ label, value string }

// alignRows pads the labels so that all values start in the same column.
func alignRows(rows []row) string {
	width := 0
	for _, r := range rows {
		width = max(width, len(r.label))
	}
	var out strings.Builder
	for _, r := range rows {
		fmt.Fprintf(&out, "%-*s %s\n", width+1, r.label+":", r.value)
	}
	return out.String()
}

func describeCertificate(cert *x509.Certificate, path string) string {
	return alignRows([]row{
		{"Issuer", formatName(cert.RawIssuer)},
		{"Subject", formatName(cert.RawSubject)},
		{"Subject Alt Name", joinSANs(cert.DNSNames, cert.IPAddresses, cert.EmailAddresses, cert.URIs)},
		{"Is CA", fmt.Sprint(cert.IsCA)},
		{"Serial Number", formatSerial(cert.SerialNumber)},
		{"Effective Date", formatDate(cert.NotBefore)},
		{"Expiration Date", formatDate(cert.NotAfter)},
		{"Basic Constraints", criticality(cert.Extensions, oidBasicConstraints)},
		{"Authority Key Identifier", criticality(cert.Extensions, oidAuthorityKeyID)},
	}) + opensslHint("x509", path)
}

// describeRequest covers what a request holds: it has no issuer, serial number
// or dates until a CA signs it.
func describeRequest(request *x509.CertificateRequest, path string) string {
	signature := "valid"
	if err := request.CheckSignature(); err != nil {
		signature = "NOT valid (" + strings.TrimPrefix(err.Error(), "x509: ") + ")"
	}
	return alignRows([]row{
		{"Type", "Certificate signing request"},
		{"Subject", formatName(request.RawSubject)},
		{"Subject Alt Name", joinSANs(request.DNSNames, request.IPAddresses, request.EmailAddresses, request.URIs)},
		{"Is CA", fmt.Sprint(requestsCA(request.Extensions))},
		{"Basic Constraints", criticality(request.Extensions, oidBasicConstraints)},
		{"Public Key", request.PublicKeyAlgorithm.String()},
		{"Signature", signature},
	}) + opensslHint("req", path)
}

func opensslHint(tool, path string) string {
	if path == "-" || path == "" {
		path = "<file>"
	} else if strings.Contains(path, " ") {
		path = `"` + path + `"`
	}
	return fmt.Sprintf("\nFor every detail, run: openssl %s -in %s -noout -text\n", tool, path)
}

func criticality(extensions []pkix.Extension, id asn1.ObjectIdentifier) string {
	for _, e := range extensions {
		if e.Id.Equal(id) {
			return fmt.Sprintf("Critical:%t", e.Critical)
		}
	}
	return "(none)"
}

func requestsCA(extensions []pkix.Extension) bool {
	for _, e := range extensions {
		if e.Id.Equal(oidBasicConstraints) {
			var constraints struct {
				IsCA       bool `asn1:"optional"`
				MaxPathLen int  `asn1:"optional,default:-1"`
			}
			_, err := asn1.Unmarshal(e.Value, &constraints)
			return err == nil && constraints.IsCA
		}
	}
	return false
}

func joinSANs(dns []string, ips []net.IP, emails []string, uris []*url.URL) string {
	var all []string
	for _, name := range dns {
		all = append(all, printable(name))
	}
	for _, ip := range ips {
		all = append(all, ip.String())
	}
	for _, email := range emails {
		all = append(all, printable(email))
	}
	for _, uri := range uris {
		all = append(all, printable(uri.String()))
	}
	if len(all) == 0 {
		return "(none)"
	}
	return strings.Join(all, ", ")
}

func formatSerial(n *big.Int) string {
	digits := n.Bytes()
	if len(digits) == 0 {
		digits = []byte{0}
	}
	if n.Sign() < 0 {
		return "-" + colonHex(digits)
	}
	return colonHex(digits)
}

func colonHex(data []byte) string {
	return strings.ReplaceAll(fmt.Sprintf("% X", data), " ", ":")
}

func formatDate(t time.Time) string {
	return t.UTC().Format("2006-01-02 15:04:05 MST")
}
