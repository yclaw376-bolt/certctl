# certctl

A small command-line tool that makes, signs, reads and checks X.509
certificates. It is an original implementation written from a description of
how the tool should behave, and it uses only the Go standard library.

## Build and test

```sh
go build -o certctl.exe -ldflags "-X main.buildCommit=abc1234 -X main.buildVersion=1.0.0" .
go vet ./...
go test ./...
```

Leave out `.exe` on Linux and macOS. The tests need no internet connection.

Go keeps its caches and usage counters in your user profile. To keep them off
drive C: on Windows, set these first (PowerShell):

```powershell
$env:APPDATA = $env:LOCALAPPDATA = 'D:\go-work'      # settings and usage counters
$env:GOCACHE = 'D:\go-work\cache'
$env:GOPATH  = 'D:\go-work\path'
$env:TEMP = $env:TMP = $env:GOTMPDIR = 'D:\go-work\tmp'
New-Item -ItemType Directory -Force $env:GOTMPDIR
```

certctl itself writes only the files you name, or the default names below in
the current folder.

## Quick start

```sh
# 1. A root CA
certctl genca --subject "C=KR/O=Any Corp/CN=Any Root CA" --days 3650 --key ca.key --cert ca.crt

# 2. A server certificate signed by it
certctl sign --ca-key ca.key --ca-cert ca.crt --subject "C=KR/O=Any Corp/CN=any.com" --san "any.com,*.any.com,10.0.0.1" --key any.key --cert any.crt

# 3. Check it and look at it
certctl verify --cert any.crt --key any.key --ca ca.crt
certctl show any.crt
```

## Commands

| Command | Other names | What it does |
| --- | --- | --- |
| `genca` | `generate-ca`, `create-ca` | Root CA: new RSA key and self-signed certificate |
| `generate` | `create`, `gen` | Self-signed certificate for a server or client |
| `sign` | | New key and a certificate issued by your CA |
| `show <file or ->` | | Describe a PEM certificate or signing request |
| `fetch <address>` | | Get the certificate a TLS server presents |
| `verify` | | Check a certificate against its key, its CA or both |
| `version` | | Build commit and build version |

`certctl help`, `certctl help <command>` and `certctl <command> --help` (or
`-h`) explain each one. Flags can be written `--name value` or `--name=value`.

The exit code is 0 on success. On failure certctl prints `Error: <reason>` to
standard error and exits with 1.

### genca and generate

| Flag | Default | Meaning |
| --- | --- | --- |
| `--subject` | required | Owner name |
| `--san` | | Host names and IP addresses |
| `--ku`, `--eku` | | Usages to add |
| `--nodefault` | off | Leave out the usual usages |
| `--days` | 365 | Validity |
| `--size` | 2048 | RSA key length, 1024 to 16384 |
| `--key` | `certctl.key` | Private key file |
| `--cert` | `certctl.crt` | Certificate file |

**Existing output files are replaced without asking.** `genca` and `generate`
share the same default names, so name your CA's files yourself.

### sign

| Flag | Default | Meaning |
| --- | --- | --- |
| `--ca-key`, `--ca-cert` | required | The issuing CA |
| `--is-ca` | off | Issue an intermediate CA |
| `--subject`, `--san` | | A leaf needs at least one, a CA needs `--subject` |
| `--usage`, `--extusage` | | Usages, replacing the usual ones for that list |
| `--days` | 365 | Validity |
| `--size` | 2048 | RSA key length |
| `--key` | `certctl-signed.key` | Private key file |
| `--cert` | `certctl-signed.crt` | Certificate file |

`sign` refuses a CA key that does not belong to the CA certificate, and a
certificate that is not allowed to issue others.

### show

Reads a file, or standard input for `-`. If the input holds several
certificates, all of them are described. Dates are in UTC.

### fetch

Accepts `https://host/path`, `host` or `host:port`; the port is 443 unless
given. `--file` saves every certificate the server
sends as PEM, its own first, and `--noout` skips the
description. Trust is not checked, so seeing a certificate here does not mean
it is genuine. Proxies are not used.

### verify

`--cert` plus `--key`, `--ca` or both. `--ca` must be the CA that signed the
certificate directly: for a chain, check each link in turn. Dates, host names
and revocation are not checked.

## Values

**Subject**: `C=KR/ST=Seoul/L=Gangnam/O=Any Corp/OU=Dev/CN=any.com`, with an
optional leading slash. Only C, ST, L, O, OU and CN are accepted. Write `\/` for
a slash inside a value. In Git Bash leave out the leading slash, because that
shell turns it into a Windows path.

**SAN**: comma separated. IP addresses become IP entries and everything else a
DNS entry; `*.any.com` is allowed. Browsers look only at these entries and
ignore CN, so give at least one for a web server.

**Key usages**: digitalSignature, contentCommitment, keyEncipherment,
dataEncipherment, keyAgreement, keyCertSign, cRLSign, encipherOnly,
decipherOnly.

**Extended key usages**: any, serverAuth, clientAuth, codeSigning,
emailProtection, IPSECEndSystem, IPSECTunnel, IPSECUser, timeStamping,
OCSPSigning, netscapeServerGatedCrypto, microsoftServerGatedCrypto,
microsoftCommercialCodeSigning, microsoftKernelCodeSigning.

Both lists are comma separated and ignore letter case.

**Usual usages**: a CA gets certificate and CRL signing. A leaf gets digital
signature, key encipherment, and server and client authentication.

## Private key files

Private keys are unencrypted RSA PEM files created with mode 0600, so only
their owner can read them. Windows has no such mode: there the file inherits
the access rights of its folder, so keep keys in a folder only you can open.

## Picture of the output

`certctl --screenshot out.png [command ...]` runs a command and saves what it
printed as a PNG instead of showing it.
