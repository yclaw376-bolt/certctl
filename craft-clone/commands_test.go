package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"image/png"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// Go refuses RSA keys below 1024 bits, so that is the smallest used here.
const smallKey = "--size=1024"

type result struct {
	code        int
	out, errOut string
}

func certctl(stdin string, args ...string) result {
	var out, errOut bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errOut)
	return result{code, out.String(), errOut.String()}
}

// must runs a command that has to succeed and returns what it printed.
func must(t *testing.T, args ...string) string {
	t.Helper()
	r := certctl("", args...)
	if r.code != 0 || r.errOut != "" {
		t.Fatalf("certctl %v: exit %d, %s", args, r.code, r.errOut)
	}
	return r.out
}

// mustFail runs a command that has to fail with a message containing want.
func mustFail(t *testing.T, want string, args ...string) result {
	t.Helper()
	r := certctl("", args...)
	if r.code != 1 || !strings.HasPrefix(r.errOut, "Error: ") || !strings.Contains(r.errOut, want) {
		t.Errorf("certctl %v: exit %d, stderr %q, want exit 1 mentioning %q", args, r.code, r.errOut, want)
	}
	return r
}

func load(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	cert, err := readCertificate(path)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func makeCA(t *testing.T, name string) (key, cert string) {
	t.Helper()
	key, cert = name+".key", name+".crt"
	must(t, "genca", "--subject", "O=Any Corp/CN="+name, smallKey, "--key", key, "--cert", cert)
	return key, cert
}

func TestGenCA(t *testing.T) {
	t.Chdir(t.TempDir())
	out := must(t, "genca", "--subject", "/C=KR/CN=Any Root", smallKey, "--days=10")
	if want := "Writing new private key to 'certctl.key'\nWriting new certificate to 'certctl.crt'\n"; out != want {
		t.Errorf("printed %q", out)
	}
	cert := load(t, "certctl.crt")
	if !cert.IsCA || cert.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign|x509.KeyUsageCRLSign || len(cert.ExtKeyUsage) != 0 {
		t.Errorf("IsCA %v, usages %b %v", cert.IsCA, cert.KeyUsage, cert.ExtKeyUsage)
	}
	if cert.NotAfter.Sub(cert.NotBefore) != 10*24*time.Hour {
		t.Errorf("valid from %v to %v", cert.NotBefore, cert.NotAfter)
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		t.Error(err)
	}
	if !bytes.Equal(cert.SubjectKeyId, cert.AuthorityKeyId) || len(cert.SubjectKeyId) == 0 {
		t.Error("a root's authority key identifier should be its own")
	}

	data, err := os.ReadFile("certctl.key")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte("-----BEGIN RSA PRIVATE KEY-----")) {
		t.Error("the private key is not RSA PEM")
	}
	key, err := readPrivateKey("certctl.key")
	if err != nil {
		t.Fatal(err)
	}
	if bits := key.(*rsa.PrivateKey).N.BitLen(); bits != 1024 {
		t.Errorf("key has %d bits", bits)
	}
}

func TestDefaultSizeAndDays(t *testing.T) {
	t.Chdir(t.TempDir())
	must(t, "generate", "--subject=CN=any.com")
	cert := load(t, "certctl.crt")
	if bits := cert.PublicKey.(*rsa.PublicKey).N.BitLen(); bits != 2048 {
		t.Errorf("default key has %d bits", bits)
	}
	if got := cert.NotAfter.Sub(cert.NotBefore); got != 365*24*time.Hour {
		t.Errorf("default validity is %v", got)
	}
}

func TestPrivateKeyPermission(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no owner/group/other permission bits")
	}
	t.Chdir(t.TempDir())
	// Also when it replaces a file that everyone could read.
	if err := os.WriteFile("certctl.key", []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	must(t, "generate", "--subject=CN=any.com", smallKey)
	info, err := os.Stat("certctl.key")
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode is %v", info.Mode())
	}
}

func TestGenerate(t *testing.T) {
	t.Chdir(t.TempDir())
	must(t, "generate", "--subject", "CN=any.com", "--san", "any.com,*.any.com,10.0.0.1", smallKey, "--eku", "codeSigning", "--key=a.key", "--cert=a.crt")
	cert := load(t, "a.crt")
	if cert.IsCA || cert.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment {
		t.Errorf("IsCA %v, key usage %b", cert.IsCA, cert.KeyUsage)
	}
	if want := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageCodeSigning}; !slices.Equal(cert.ExtKeyUsage, want) {
		t.Errorf("extended key usage %v", cert.ExtKeyUsage)
	}
	for _, host := range []string{"any.com", "www.any.com", "10.0.0.1"} {
		if err := cert.VerifyHostname(host); err != nil {
			t.Error(err)
		}
	}
}

func TestNoDefault(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, name := range []string{"genca", "generate"} {
		must(t, name, "--subject=CN=x", smallKey, "--nodefault")
		if cert := load(t, "certctl.crt"); cert.KeyUsage != 0 || len(cert.ExtKeyUsage) != 0 {
			t.Errorf("%s added usages %b %v", name, cert.KeyUsage, cert.ExtKeyUsage)
		}
		must(t, name, "--subject=CN=x", smallKey, "--nodefault", "--ku=keyAgreement,decipherOnly", "--eku=OCSPSigning")
		cert := load(t, "certctl.crt")
		if cert.KeyUsage != x509.KeyUsageKeyAgreement|x509.KeyUsageDecipherOnly || !slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}) {
			t.Errorf("%s gave usages %b %v", name, cert.KeyUsage, cert.ExtKeyUsage)
		}
	}
}

func TestAliases(t *testing.T) {
	t.Chdir(t.TempDir())
	for alias, isCA := range map[string]bool{"generate-ca": true, "create-ca": true, "create": false, "gen": false} {
		must(t, alias, "--subject=CN=x", smallKey)
		if load(t, "certctl.crt").IsCA != isCA {
			t.Errorf("%s made the wrong kind of certificate", alias)
		}
	}
}

func TestBadInputWritesNothing(t *testing.T) {
	t.Chdir(t.TempDir())
	mustFail(t, "--subject is required", "genca")
	mustFail(t, "unknown part", "genca", "--subject=XX=1")
	mustFail(t, "SAN", "generate", "--subject=CN=x", "--san=a,,b")
	mustFail(t, "unknown key usage", "generate", "--subject=CN=x", "--ku=nope")
	mustFail(t, "unknown extended key usage", "generate", "--subject=CN=x", "--eku=nope")
	mustFail(t, "--days", "generate", "--subject=CN=x", "--days=0")
	mustFail(t, "--days", "generate", "--subject=CN=x", "--days", "-5")
	mustFail(t, "--days", "generate", "--subject=CN=x", "--days=soon")
	mustFail(t, "9999", "generate", "--subject=CN=x", "--days=3000000", "--key=9999.key")
	mustFail(t, "--size", "generate", "--subject=CN=x", "--size=512")
	mustFail(t, "different files", "generate", "--subject=CN=x", "--key=a", "--cert=./a")
	mustFail(t, "cannot write the certificate", "generate", "--subject=CN=x", smallKey, "--cert=missing/a.crt")
	mustFail(t, "cannot write the private key", "generate", "--subject=CN=x", smallKey, "--key=missing/a.key")
	mustFail(t, "unknown flag --is-ca", "generate", "--is-ca")
	mustFail(t, "unexpected argument", "generate", "extra")
	left, err := os.ReadDir(".")
	if err != nil || len(left) != 0 {
		t.Errorf("files left behind: %v %v", left, err)
	}
}

func TestSignAndVerify(t *testing.T) {
	t.Chdir(t.TempDir())
	caKey, caCert := makeCA(t, "root")
	otherKey, otherCert := makeCA(t, "other")

	out := must(t, "sign", "--ca-key", caKey, "--ca-cert", caCert, "--subject", "CN=any.com", "--san", "any.com", smallKey)
	if want := "Writing new private key to 'certctl-signed.key'\nWriting new certificate to 'certctl-signed.crt'\n"; out != want {
		t.Errorf("printed %q", out)
	}
	root, leaf := load(t, caCert), load(t, "certctl-signed.crt")
	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "any.com"}); err != nil {
		t.Error(err)
	}
	if leaf.IsCA || !bytes.Equal(leaf.AuthorityKeyId, root.SubjectKeyId) {
		t.Error("wrong kind of certificate or authority key identifier")
	}

	const caOK = "Verified OK: the certificate matches CA\n"
	const keyOK = "Verified OK: the certificate matches private key\n"
	cert, key := "--cert=certctl-signed.crt", "--key=certctl-signed.key"
	if got := must(t, "verify", key, "--ca", caCert, cert); got != caOK+keyOK {
		t.Errorf("printed %q", got)
	}
	if got := must(t, "verify", cert, key); got != keyOK {
		t.Errorf("printed %q", got)
	}
	if got := must(t, "verify", cert, "--ca", caCert); got != caOK {
		t.Errorf("printed %q", got)
	}

	if r := mustFail(t, "does not match private key", "verify", cert, "--key", otherKey, "--ca", caCert); r.out != caOK {
		t.Errorf("printed %q", r.out)
	}
	if r := mustFail(t, "does not match CA", "verify", cert, key, "--ca", otherCert); r.out != keyOK {
		t.Errorf("printed %q", r.out)
	}
	mustFail(t, "--cert is required", "verify", key)
	mustFail(t, "--key, --ca or both", "verify", cert)
	mustFail(t, "missing.crt", "verify", "--cert=missing.crt", key)
	mustFail(t, "no PEM private key", "verify", cert, "--key", caCert)

	// A CA with the same name but another key must not pass.
	must(t, "genca", "--subject=O=Any Corp/CN=root", smallKey, "--key=fake.key", "--cert=fake.crt")
	mustFail(t, "does not match CA", "verify", cert, "--ca=fake.crt")
}

func TestSignOptions(t *testing.T) {
	t.Chdir(t.TempDir())
	caKey, caCert := makeCA(t, "root")
	base := []string{"sign", "--ca-key", caKey, "--ca-cert", caCert, smallKey}

	must(t, append(base, "--san=any.com", "--usage=digitalSignature", "--extusage=clientAuth")...)
	cert := load(t, "certctl-signed.crt")
	if cert.KeyUsage != x509.KeyUsageDigitalSignature || !slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
		t.Errorf("usages %b %v", cert.KeyUsage, cert.ExtKeyUsage)
	}

	mustFail(t, "--subject, --san or both", base...)
	mustFail(t, "--subject is required", append(base, "--is-ca", "--san=x")...)
	mustFail(t, "--ca-key is required", "sign", "--subject=CN=x")
	mustFail(t, "--ca-cert is required", "sign", "--subject=CN=x", "--ca-key", caKey)
	mustFail(t, "overwrite", append(base, "--subject=CN=x", "--key", caKey)...)
	mustFail(t, "overwrite", append(base, "--subject=CN=x", "--cert", caCert)...)
}

func TestSignRefusesUnfitCA(t *testing.T) {
	t.Chdir(t.TempDir())
	caKey, caCert := makeCA(t, "root")
	otherKey, _ := makeCA(t, "other")
	mustFail(t, "does not match the CA private key", "sign", "--ca-key", otherKey, "--ca-cert", caCert, "--subject=CN=x")

	must(t, "generate", "--subject=CN=leaf", smallKey, "--key=leaf.key", "--cert=leaf.crt")
	mustFail(t, "is not a CA certificate", "sign", "--ca-key=leaf.key", "--ca-cert=leaf.crt", "--subject=CN=x")

	must(t, "genca", "--subject=CN=crl", smallKey, "--nodefault", "--ku=cRLSign", "--key=crl.key", "--cert=crl.crt")
	mustFail(t, "not allowed to sign", "sign", "--ca-key=crl.key", "--ca-cert=crl.crt", "--subject=CN=x")

	if _, err := os.Stat("certctl-signed.key"); err == nil {
		t.Error("a refused request still wrote a key")
	}
	_ = caKey
}

func TestIntermediateChain(t *testing.T) {
	t.Chdir(t.TempDir())
	rootKey, rootCert := makeCA(t, "root")
	must(t, "sign", "--is-ca", "--ca-key", rootKey, "--ca-cert", rootCert, "--subject=CN=Issuing", smallKey, "--key=mid.key", "--cert=mid.crt")
	must(t, "sign", "--ca-key=mid.key", "--ca-cert=mid.crt", "--subject=CN=any.com", "--san=any.com", smallKey, "--key=leaf.key", "--cert=leaf.crt")

	must(t, "verify", "--cert=mid.crt", "--ca", rootCert, "--key=mid.key")
	must(t, "verify", "--cert=leaf.crt", "--ca=mid.crt", "--key=leaf.key")
	mustFail(t, "does not match CA", "verify", "--cert=leaf.crt", "--ca", rootCert)

	mid, leaf := load(t, "mid.crt"), load(t, "leaf.crt")
	if !mid.IsCA || mid.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign|x509.KeyUsageCRLSign {
		t.Errorf("intermediate: IsCA %v, usage %b", mid.IsCA, mid.KeyUsage)
	}
	roots, mids := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(load(t, rootCert))
	mids.AddCert(mid)
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: mids, DNSName: "any.com"})
	if err != nil || len(chains) != 1 || len(chains[0]) != 3 {
		t.Errorf("chains %v, %v", chains, err)
	}

	// A bundle works both for --ca and for show.
	bundle := append(encodeCertificate(load(t, rootCert).Raw), encodeCertificate(mid.Raw)...)
	if err := os.WriteFile("bundle.crt", bundle, 0o644); err != nil {
		t.Fatal(err)
	}
	must(t, "verify", "--cert=leaf.crt", "--ca=bundle.crt")
	if out := must(t, "show", "bundle.crt"); strings.Count(out, "Serial Number:") != 2 {
		t.Errorf("show printed %q", out)
	}
}

func TestShowCertificate(t *testing.T) {
	t.Chdir(t.TempDir())
	caKey, caCert := makeCA(t, "root")
	must(t, "sign", "--ca-key", caKey, "--ca-cert", caCert, "--subject=C=KR/CN=any.com", "--san=any.com,10.0.0.1", smallKey)
	cert := load(t, "certctl-signed.crt")
	out := must(t, "show", "certctl-signed.crt")

	want := []row{
		{"Issuer", "O=Any Corp/CN=root"},
		{"Subject", "C=KR/CN=any.com"},
		{"Subject Alt Name", "any.com, 10.0.0.1"},
		{"Is CA", "false"},
		{"Serial Number", colonHex(cert.SerialNumber.Bytes())},
		{"Effective Date", cert.NotBefore.Format("2006-01-02 15:04:05") + " UTC"},
		{"Expiration Date", cert.NotAfter.Format("2006-01-02 15:04:05") + " UTC"},
		{"Basic Constraints", "Critical:true"},
		{"Authority Key Identifier", "Critical:false"},
	}
	lines := strings.Split(out, "\n")
	column := len("Authority Key Identifier: ")
	for i, w := range want {
		if !strings.HasPrefix(lines[i], w.label+":") || lines[i][column-1:] != " "+w.value {
			t.Errorf("line %d is %q, want %v", i+1, lines[i], w)
		}
	}
	if !strings.Contains(out, "openssl x509 -in certctl-signed.crt -noout -text") {
		t.Error("the openssl hint is missing")
	}

	data, err := os.ReadFile("certctl-signed.crt")
	if err != nil {
		t.Fatal(err)
	}
	r := certctl(string(data), "show", "-")
	if r.code != 0 || !strings.HasPrefix(r.out, strings.Join(lines[:9], "\n")) {
		t.Errorf("reading standard input gave %+v", r)
	}

	mustFail(t, "no PEM certificate", "show", caKey)
	mustFail(t, "missing.crt", "show", "missing.crt")
	mustFail(t, "exactly one", "show")
	if r := certctl("rubbish", "show", "-"); r.code != 1 || r.out != "" {
		t.Errorf("rubbish gave %+v", r)
	}
	if r := certctl("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "show", "-"); r.code != 1 {
		t.Errorf("a broken certificate gave %+v", r)
	}
}

func TestShowRequest(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	constraints, err := asn1.Marshal(struct{ IsCA bool }{true})
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:         pkix.Name{Country: []string{"KR"}, CommonName: "any.com"},
		DNSNames:        []string{"any.com", "*.any.com"},
		ExtraExtensions: []pkix.Extension{{Id: oidBasicConstraints, Critical: true, Value: constraints}},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	request := func(der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	}
	r := certctl(request(der), "show", "-")
	if r.code != 0 {
		t.Fatal(r.errOut)
	}
	for _, want := range []string{"signing request", "C=KR/CN=any.com", "any.com, *.any.com", "Critical:true", "RSA", " valid", "openssl req "} {
		if !strings.Contains(r.out, want) {
			t.Errorf("%q is missing from:\n%s", want, r.out)
		}
	}
	if !strings.Contains(strings.Join(strings.Fields(r.out), " "), "Is CA: true") {
		t.Errorf("the request for a CA is not shown:\n%s", r.out)
	}

	der[len(der)-1] ^= 1 // damage the signature
	if r := certctl(request(der), "show", "-"); !strings.Contains(r.out, "NOT valid") {
		t.Errorf("a damaged signature went unnoticed:\n%s", r.out)
	}
}

func TestFetch(t *testing.T) {
	t.Chdir(t.TempDir())
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	want := server.Certificate()
	address := server.Listener.Addr().String()

	for _, target := range []string{server.URL, server.URL + "/some/path", address} {
		if out := must(t, "fetch", target); !strings.Contains(out, colonHex(want.SerialNumber.Bytes())) || !strings.Contains(out, "example.com") {
			t.Errorf("fetch %s printed %q", target, out)
		}
	}

	if out := must(t, "fetch", address, "--noout"); out != "" {
		t.Errorf("--noout printed %q", out)
	}
	if out := must(t, "fetch", "--file", "server.crt", "--noout", address); out != "Saved the certificate to 'server.crt'\n" {
		t.Errorf("printed %q", out)
	}
	if !load(t, "server.crt").Equal(want) {
		t.Error("the saved certificate differs from the server's")
	}

	mustFail(t, "only https", "fetch", "http://"+address)
	server.Close()
	mustFail(t, "cannot get a certificate", "fetch", address)
}

// Everything the server sends is saved, its own certificate first.
func TestFetchSavesWholeChain(t *testing.T) {
	t.Chdir(t.TempDir())
	must(t, "genca", "--subject", "CN=Chain Root", "--key", "ca.key", "--cert", "ca.crt")
	must(t, "sign", "--ca-key", "ca.key", "--ca-cert", "ca.crt", "--subject", "CN=chain.test", "--key", "s.key", "--cert", "s.crt")
	pair, err := tls.LoadX509KeyPair("s.crt", "s.key")
	if err != nil {
		t.Fatal(err)
	}
	pair.Certificate = append(pair.Certificate, load(t, "ca.crt").Raw)
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	server.StartTLS()
	defer server.Close()
	must(t, "fetch", server.URL, "--file", "chain.pem", "--noout")
	got, err := os.ReadFile("chain.pem")
	if err != nil {
		t.Fatal(err)
	}
	want := append(encodeCertificate(pair.Certificate[0]), encodeCertificate(pair.Certificate[1])...)
	if string(got) != string(want) {
		t.Errorf("saved %d bytes, want the %d bytes of both certificates", len(got), len(want))
	}
}

// The server's certificate can still be read when the server wants one from us.
func TestFetchFromServerWantingClientCertificate(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		server := httptest.NewUnstartedServer(http.NotFoundHandler())
		server.Config.ErrorLog = log.New(io.Discard, "", 0)
		server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: version, MaxVersion: version}
		server.StartTLS()
		if out := must(t, "fetch", server.URL); !strings.Contains(out, "example.com") {
			t.Errorf("printed %q", out)
		}
		server.Close()
	}
}

func TestVersion(t *testing.T) {
	oldCommit, oldVersion := buildCommit, buildVersion
	defer func() { buildCommit, buildVersion = oldCommit, oldVersion }()
	buildCommit, buildVersion = "abc1234", "1.2.3"
	if out := must(t, "version"); out != "Build commit:  abc1234\nBuild version: 1.2.3\n" {
		t.Errorf("printed %q", out)
	}
}

func TestHelp(t *testing.T) {
	general := must(t)
	for _, word := range []string{"help", "-h", "--help"} {
		if must(t, word) != general {
			t.Errorf("%s differs from the general help", word)
		}
	}
	for _, c := range commandList() {
		if !strings.Contains(general, c.name) {
			t.Errorf("%s is missing from the general help", c.name)
		}
		help := must(t, "help", c.name)
		for _, word := range []string{"help", "-h", "--help"} {
			if must(t, c.name, word) != help {
				t.Errorf("certctl %s %s differs from certctl help %s", c.name, word, c.name)
			}
		}
		for _, f := range c.flags {
			if !strings.Contains(help, "--"+f.name) {
				t.Errorf("--%s is missing from the help of %s", f.name, c.name)
			}
		}
	}
	mustFail(t, "unknown command", "nope")
	mustFail(t, "unknown command", "help", "nope")
}

func TestScreenshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "now.png")
	if out := must(t, "--screenshot", path, "version"); out != "" {
		t.Errorf("printed %q", out)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	img, err := png.Decode(file)
	if err != nil {
		t.Fatal(err)
	}
	if size := img.Bounds().Size(); size.X < 400 || size.Y < 300 {
		t.Errorf("the picture is %v", size)
	}
	mustFail(t, "--screenshot", "--screenshot")
}
