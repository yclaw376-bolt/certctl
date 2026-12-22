package main

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
)

func runVerify(in *input) error {
	if in.value("cert") == "" {
		return errors.New("--cert is required")
	}
	if in.value("key") == "" && in.value("ca") == "" {
		return errors.New("give --key, --ca or both to check the certificate against")
	}
	cert, err := readCertificate(in.value("cert"))
	if err != nil {
		return err
	}

	// Both checks run even if the first fails, so one call tells the whole story.
	var failures []string
	if path := in.value("ca"); path != "" {
		if err := checkCA(cert, path); err != nil {
			failures = append(failures, err.Error())
		} else {
			fmt.Fprintln(in.stdout, "Verified OK: the certificate matches CA")
		}
	}
	if path := in.value("key"); path != "" {
		key, err := readPrivateKey(path)
		switch {
		case err != nil:
			failures = append(failures, err.Error())
		case !keyMatches(cert, key):
			failures = append(failures, "the certificate does not match private key")
		default:
			fmt.Fprintln(in.stdout, "Verified OK: the certificate matches private key")
		}
	}
	if len(failures) > 0 {
		return errors.New(strings.Join(failures, "; "))
	}
	return nil
}

// checkCA passes if any certificate in the file directly signed cert.
func checkCA(cert *x509.Certificate, path string) error {
	candidates, err := readCertificates(path)
	if err != nil {
		return err
	}
	reason := "it was issued under another name"
	for _, ca := range candidates {
		if !bytes.Equal(cert.RawIssuer, ca.RawSubject) {
			continue
		}
		err := cert.CheckSignatureFrom(ca)
		if err == nil {
			return nil
		}
		reason = strings.TrimPrefix(err.Error(), "x509: ")
	}
	return fmt.Errorf("the certificate does not match CA (%s)", reason)
}
