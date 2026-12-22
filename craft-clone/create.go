package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

func runSelfSigned(in *input, isCA bool) error {
	if in.value("subject") == "" {
		return errors.New("--subject is required")
	}
	template, size, err := newTemplate(in, isCA)
	if err != nil {
		return err
	}
	usage, err := parseKeyUsage(in.value("ku"))
	if err != nil {
		return err
	}
	extUsage, err := parseExtKeyUsage(in.value("eku"))
	if err != nil {
		return err
	}
	if !in.on("nodefault") {
		usualKU, usualEKU := usualUsages(isCA)
		usage |= usualKU
		extUsage = addUsages(usualEKU, extUsage...)
	}
	template.KeyUsage, template.ExtKeyUsage = usage, extUsage
	return issue(in, template, size, nil, nil)
}

func runSign(in *input) error {
	isCA := in.on("is-ca")
	for _, name := range []string{"ca-key", "ca-cert"} {
		if in.value(name) == "" {
			return fmt.Errorf("--%s is required", name)
		}
	}
	if in.value("subject") == "" && (isCA || in.value("san") == "") {
		if isCA {
			return errors.New("--subject is required for a CA certificate")
		}
		return errors.New("give --subject, --san or both")
	}
	template, size, err := newTemplate(in, isCA)
	if err != nil {
		return err
	}
	template.KeyUsage, template.ExtKeyUsage = usualUsages(isCA)
	if text := in.value("usage"); text != "" {
		if template.KeyUsage, err = parseKeyUsage(text); err != nil {
			return err
		}
	}
	if text := in.value("extusage"); text != "" {
		if template.ExtKeyUsage, err = parseExtKeyUsage(text); err != nil {
			return err
		}
	}

	for _, out := range []string{"key", "cert"} {
		for _, source := range []string{"ca-key", "ca-cert"} {
			if samePath(in.value(out), in.value(source)) {
				return fmt.Errorf("--%s would overwrite the file given as --%s", out, source)
			}
		}
	}
	caCert, err := readCertificate(in.value("ca-cert"))
	if err != nil {
		return err
	}
	caKey, err := readPrivateKey(in.value("ca-key"))
	if err != nil {
		return err
	}
	switch {
	case !keyMatches(caCert, caKey):
		return errors.New("the CA certificate does not match the CA private key")
	case !caCert.BasicConstraintsValid || !caCert.IsCA:
		return fmt.Errorf("'%s' is not a CA certificate", in.value("ca-cert"))
	case caCert.KeyUsage != 0 && caCert.KeyUsage&x509.KeyUsageCertSign == 0:
		return fmt.Errorf("'%s' is not allowed to sign certificates", in.value("ca-cert"))
	case isCA && caCert.MaxPathLen == 0:
		return fmt.Errorf("'%s' is not allowed to issue further CAs", in.value("ca-cert"))
	}
	return issue(in, template, size, caCert, caKey)
}

// newTemplate fills in everything the creating commands share, except usages.
func newTemplate(in *input, isCA bool) (*x509.Certificate, int, error) {
	if in.value("key") == "" || in.value("cert") == "" {
		return nil, 0, errors.New("--key and --cert need a file name")
	}
	if samePath(in.value("key"), in.value("cert")) {
		return nil, 0, errors.New("--key and --cert must be different files")
	}
	name, err := parseSubject(in.value("subject"))
	if err != nil {
		return nil, 0, err
	}
	rawName, err := asn1.Marshal(name)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid subject: %w", err)
	}
	dns, ips, err := parseSANs(in.value("san"))
	if err != nil {
		return nil, 0, err
	}
	days, err := in.number("days", 1, 3_000_000)
	if err != nil {
		return nil, 0, err
	}
	size, err := in.number("size", 1024, 16384)
	if err != nil {
		return nil, 0, err
	}
	start := time.Now().UTC().Truncate(time.Second)
	end := start.AddDate(0, 0, days)
	if end.Year() > 9999 {
		return nil, 0, errors.New("--days goes past the year 9999, the last a certificate can hold")
	}
	serial, err := newSerial()
	if err != nil {
		return nil, 0, err
	}
	return &x509.Certificate{
		SerialNumber:          serial,
		RawSubject:            rawName,
		DNSNames:              dns,
		IPAddresses:           ips,
		NotBefore:             start,
		NotAfter:              end,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}, size, nil
}

// newSerial returns a positive random number of up to 127 bits.
func newSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 127)
	n, err := rand.Int(rand.Reader, limit.Sub(limit, big.NewInt(1)))
	if err != nil {
		return nil, err
	}
	return n.Add(n, big.NewInt(1)), nil
}

// issue creates the key, signs the certificate and writes both files. Without
// a CA the certificate signs itself.
func issue(in *input, template *x509.Certificate, size int, ca *x509.Certificate, caKey crypto.Signer) error {
	key, err := rsa.GenerateKey(rand.Reader, size)
	if err != nil {
		return fmt.Errorf("cannot create the private key: %w", err)
	}
	sum := sha256.Sum256(x509.MarshalPKCS1PublicKey(&key.PublicKey))
	template.SubjectKeyId = sum[:20]

	parent, signer := template, crypto.Signer(key)
	if ca != nil {
		parent, signer = ca, caKey
	}
	template.AuthorityKeyId = parent.SubjectKeyId

	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		return fmt.Errorf("cannot create the certificate: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return writePair(in.stdout, in.value("key"), keyPEM, in.value("cert"), encodeCertificate(der))
}

func encodeCertificate(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// writePair opens both files before changing either, so that a bad path cannot
// leave a new key beside an old certificate.
func writePair(log io.Writer, keyPath string, keyPEM []byte, certPath string, certPEM []byte) error {
	_, statErr := os.Stat(keyPath)
	keyIsNew := errors.Is(statErr, os.ErrNotExist)
	keyFile, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("cannot write the private key: %w", err)
	}
	certFile, err := os.OpenFile(certPath, os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		keyFile.Close()
		if keyIsNew {
			os.Remove(keyPath)
		}
		return fmt.Errorf("cannot write the certificate: %w", err)
	}

	fmt.Fprintf(log, "Writing new private key to '%s'\n", keyPath)
	// An existing file keeps its old permissions, so tighten them first.
	err = os.Chmod(keyPath, 0o600)
	if err == nil {
		err = replaceContent(keyFile, keyPEM)
	}
	if closeErr := keyFile.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		certFile.Close()
		return fmt.Errorf("cannot write the private key: %w", err)
	}

	fmt.Fprintf(log, "Writing new certificate to '%s'\n", certPath)
	err = replaceContent(certFile, certPEM)
	if closeErr := certFile.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("cannot write the certificate: %w", err)
	}
	return nil
}

func replaceContent(f *os.File, data []byte) error {
	if err := f.Truncate(0); err != nil {
		return err
	}
	_, err := f.Write(data)
	return err
}

// samePath reports whether two paths lead to the same file, existing or not.
func samePath(a, b string) bool {
	infoA, errA := os.Stat(a)
	infoB, errB := os.Stat(b)
	if errA == nil && errB == nil {
		return os.SameFile(infoA, infoB)
	}
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	return errA == nil && errB == nil && absA == absB
}
