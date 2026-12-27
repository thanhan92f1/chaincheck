# chaincheck

[![CI](https://github.com/thanhan92f1/chaincheck/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/chaincheck/actions/workflows/ci.yml)

Find out why "it works in my browser" but `curl`, Java, Python, Postfix or a
payment provider's webhook client rejects your TLS certificate.

chaincheck connects to a server (directly, or after SMTP, IMAP or POP3
STARTTLS), takes the certificate chain **exactly as it was sent** and
reports the problems that break real clients. It can also check a PEM
bundle before you deploy it.

```text
$ chaincheck www.example.com
0  CN=www.example.com
   issuer:  CN=Example Issuing CA 2,O=Example Trust
   valid:   2026-05-02 .. 2026-07-31
   key:     ECDSA 256, signed with ECDSA-SHA384
+  CN=Example Issuing CA 2,O=Example Trust (fetched via AIA, not sent by the server)

trusted: no
error   missing-intermediate   the server does not send the intermediate "Example Issuing CA 2"; clients without AIA fetching (most non-browser clients) will fail
```

## Why

Browsers quietly repair broken chains: they cache intermediates and fetch
missing ones through the certificate's Authority Information Access (AIA)
URL ([RFC 5280, section 4.2.2.1](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.1)).
Most other TLS stacks (OpenSSL-based tools, Go, Java, Python, mail servers,
IoT devices) do not, so a server that forgets to send its intermediate
looks fine in a browser and fails everywhere else with errors such as
curl's "unable to get local issuer certificate"
([a very common question](https://stackoverflow.com/questions/24611640/curl-60-ssl-certificate-problem-unable-to-get-local-issuer-certificate)).
Sending certificates in the wrong order, shipping an old intermediate next
to the new one, or forgetting to renew the certificate on the mail server
are close relatives.

`openssl s_client -showcerts` prints the raw data; chaincheck tells you what
is wrong with it, names the missing certificate and exits non-zero so it can
gate a deployment or a monitoring check.

## What it checks

| Code | Severity | Meaning |
| --- | --- | --- |
| `missing-intermediate` | error | The chain only verifies after downloading an intermediate the server did not send (named in the message). |
| `untrusted` | error | The chain does not verify to a trusted root at all. |
| `out-of-order` | error | Certificates are sent in the wrong order (strict clients reject this). |
| `unrelated-certificate` | error/warning | A certificate that did not issue its predecessor, or issued nothing in the chain. |
| `expired`, `not-yet-valid` | error | A certificate in the chain is outside its validity period. |
| `hostname-mismatch` | error | The leaf does not cover the host name (SAN check). |
| `weak-key` | error | RSA key below 2048 bits. |
| `weak-signature` | error | SHA-1 or MD5 signature on a non-root certificate. |
| `no-server-auth` | error | The leaf's extended key usage does not allow TLS server authentication. |
| `expires-soon` | warning | A certificate expires within `-warn-days` (default 21). |
| `duplicate-certificate` | warning | The same certificate is sent twice. |
| `leaf-is-ca` | warning | The leaf has the CA flag set. |
| `long-validity` | warning | The leaf is valid for more than 398 days (CA/Browser Forum limit). |
| `root-included` | info | The self-signed root is sent; harmless, but wasted bytes on every handshake. |

Codes are stable and appear in the JSON output, so scripts can match on them.

## Install

Download a binary for Linux, macOS or Windows from the
[releases page](https://github.com/thanhan92f1/chaincheck/releases) and check
it against `SHA256SUMS`:

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

Or build from source with Go 1.22 or newer:

```sh
go install github.com/thanhan92f1/chaincheck/cmd/chaincheck@latest
```

## Usage

```sh
# HTTPS on port 443
chaincheck www.example.com

# another port, explicit SNI
chaincheck -servername api.example.com 192.0.2.10:8443

# mail servers
chaincheck -starttls smtp mx.example.com          # port 25
chaincheck -starttls smtp mail.example.com:587
chaincheck -starttls imap mail.example.com        # port 143
chaincheck mail.example.com:993                   # implicit TLS

# check a bundle before deploying it (leaf first, as nginx and Apache expect)
chaincheck -file fullchain.pem -servername www.example.com
chaincheck -file - < fullchain.pem

# private PKI
chaincheck -ca internal-root.pem intranet.example.com

# machine-readable output, fail on warnings too
chaincheck -json -strict www.example.com
```

Exit status: `0` no errors (warnings allowed unless `-strict`), `2` the chain
has problems, `1` usage, connection or parse failure.

| Flag | Default | Description |
| --- | --- | --- |
| `-file` | | Read a PEM bundle (or `-` for stdin) instead of connecting. |
| `-servername` | host argument | SNI and the name checked against the leaf. |
| `-starttls` | | `smtp`, `imap` or `pop3`. |
| `-ca` | system store | PEM file with trusted roots. |
| `-warn-days` | 21 | Expiry warning threshold; `0` disables it. |
| `-no-aia` | false | Do not download missing intermediates. |
| `-json` | false | Print the report as JSON. |
| `-strict` | false | Exit 2 on warnings as well. |
| `-timeout` | 10s | Connection timeout. |

## Library

```go
certs, err := chaincheck.Fetch(ctx, "www.example.com:443", chaincheck.FetchOptions{})
if err != nil {
	return err
}
report := chaincheck.Analyze(certs, chaincheck.Options{
	Hostname:    "www.example.com",
	WarnWithin:  14 * 24 * time.Hour,
	FetchIssuer: chaincheck.HTTPIssuerFetcher(nil),
})
for _, f := range report.Findings {
	fmt.Println(f.Severity, f.Code, f.Message)
}
```

`Analyze` is pure and does no I/O unless you pass `FetchIssuer`.

## Limitations

* Revocation (OCSP and CRLs) is not checked.
* AIA downloads accept DER or PEM; PKCS#7 (`.p7c`) bundles are not parsed,
  so a missing intermediate published only that way is reported as
  `untrusted` instead of being named.
* Trust is evaluated with Go's verifier against the system store (or
  `-ca`). Platform stores on Windows and macOS can differ from what Java,
  Android or an old OpenSSL ship, and cross-signed paths that a particular
  client cannot build are not simulated.
* Go's verifier does not care about order, so `trusted: yes` can appear
  together with an `out-of-order` error; the error is what strict clients
  will hit.
* Only the chain for the negotiated key type is seen; a server with both
  RSA and ECDSA certificates needs one check per certificate.
* STARTTLS covers SMTP, IMAP and POP3. LDAP, XMPP, PostgreSQL and FTP are
  not implemented.

## License

MIT, see [LICENSE](LICENSE).
