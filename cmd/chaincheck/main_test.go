package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thanhan92f1/chaincheck"
)

type testPKI struct {
	rootPEM, interPEM, leafPEM []byte
	serverCert                 tls.Certificate
}

func mintCert(t *testing.T, tmpl, parent *x509.Certificate, key, parentKey *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newTestPKI(t *testing.T, leafNotAfter time.Time) *testPKI {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	now := time.Now()
	rk, ik, lk := key(), key(), key()
	rootT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CLI Root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * 365 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	root := mintCert(t, rootT, rootT, rk, rk)
	interT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "CLI Intermediate"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * 365 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	inter := mintCert(t, interT, root, ik, rk)
	leafT := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "www.example.com"}, DNSNames: []string{"www.example.com"}, NotBefore: now.Add(-time.Hour), NotAfter: leafNotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leaf := mintCert(t, leafT, inter, lk, ik)
	enc := func(c *x509.Certificate) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return &testPKI{
		rootPEM:    enc(root),
		interPEM:   enc(inter),
		leafPEM:    enc(leaf),
		serverCert: tls.Certificate{Certificate: [][]byte{leaf.Raw, inter.Raw}, PrivateKey: lk},
	}
}

func writeFile(t *testing.T, name string, parts ...[]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, bytes.Join(parts, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runCLI(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, strings.NewReader(""), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestFileGoodChain(t *testing.T) {
	p := newTestPKI(t, time.Now().Add(60*24*time.Hour))
	bundle := writeFile(t, "bundle.pem", p.leafPEM, p.interPEM)
	ca := writeFile(t, "ca.pem", p.rootPEM)
	code, out, errOut := runCLI("-file", bundle, "-ca", ca, "-servername", "www.example.com", "-no-aia")
	if code != exitOK {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "trusted: yes") || !strings.Contains(out, "no problems found") {
		t.Fatalf("unexpected output:\n%s", out)
	}
}

func TestFileMissingIntermediateExits2(t *testing.T) {
	p := newTestPKI(t, time.Now().Add(60*24*time.Hour))
	bundle := writeFile(t, "leaf.pem", p.leafPEM)
	ca := writeFile(t, "ca.pem", p.rootPEM)
	code, out, _ := runCLI("-file", bundle, "-ca", ca, "-no-aia")
	if code != exitProblems {
		t.Fatalf("exit %d, want %d\n%s", code, exitProblems, out)
	}
	if !strings.Contains(out, "untrusted") {
		t.Fatalf("output lacks the untrusted finding:\n%s", out)
	}
}

func TestStrictTurnsWarningsIntoFailure(t *testing.T) {
	p := newTestPKI(t, time.Now().Add(3*24*time.Hour))
	bundle := writeFile(t, "bundle.pem", p.leafPEM, p.interPEM)
	ca := writeFile(t, "ca.pem", p.rootPEM)
	if code, out, _ := runCLI("-file", bundle, "-ca", ca, "-no-aia"); code != exitOK {
		t.Fatalf("warning alone must exit 0, got %d\n%s", code, out)
	}
	code, out, _ := runCLI("-file", bundle, "-ca", ca, "-no-aia", "-strict")
	if code != exitProblems || !strings.Contains(out, "expires-soon") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestJSONOutput(t *testing.T) {
	p := newTestPKI(t, time.Now().Add(60*24*time.Hour))
	bundle := writeFile(t, "bundle.pem", p.leafPEM, p.interPEM, p.rootPEM)
	ca := writeFile(t, "ca.pem", p.rootPEM)
	code, out, _ := runCLI("-file", bundle, "-ca", ca, "-no-aia", "-json")
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	var r chaincheck.Report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if len(r.Certificates) != 3 || !r.Trusted || len(r.Findings) != 1 || r.Findings[0].Code != chaincheck.CodeRootIncluded {
		t.Fatalf("unexpected report: %+v", r)
	}
}

func TestLiveServer(t *testing.T) {
	p := newTestPKI(t, time.Now().Add(60*24*time.Hour))
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{p.serverCert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()
	ca := writeFile(t, "ca.pem", p.rootPEM)
	code, out, errOut := runCLI("-ca", ca, "-servername", "www.example.com", "-no-aia", ln.Addr().String())
	if code != exitOK {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	code, out, _ = runCLI("-ca", ca, "-servername", "other.example.com", "-no-aia", ln.Addr().String())
	if code != exitProblems || !strings.Contains(out, "hostname-mismatch") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestUsageErrors(t *testing.T) {
	cases := [][]string{
		{},
		{"a.example", "b.example"},
		{"-file", "x.pem", "a.example"},
		{"-starttls", "ftp", "a.example"},
		{"-file", filepath.Join(t.TempDir(), "missing.pem")},
		{"-no-such-flag"},
	}
	for _, args := range cases {
		if code, _, _ := runCLI(args...); code != exitFailure {
			t.Errorf("%q: exit %d, want %d", args, code, exitFailure)
		}
	}
	if code, out, _ := runCLI("-version"); code != exitOK || !strings.HasPrefix(out, "chaincheck ") {
		t.Errorf("-version: exit %d, %q", code, out)
	}
	if code, _, _ := runCLI("-h"); code != exitOK {
		t.Errorf("-h: exit %d", code)
	}
}

func TestStdinBundle(t *testing.T) {
	p := newTestPKI(t, time.Now().Add(60*24*time.Hour))
	ca := writeFile(t, "ca.pem", p.rootPEM)
	var out, errOut bytes.Buffer
	in := bytes.NewReader(append(append([]byte{}, p.leafPEM...), p.interPEM...))
	if code := run([]string{"-file", "-", "-ca", ca, "-no-aia"}, in, &out, &errOut); code != exitOK {
		t.Fatalf("exit %d\n%s\n%s", code, out.String(), errOut.String())
	}
}

func TestNormalizeAddr(t *testing.T) {
	cases := []struct {
		arg   string
		proto chaincheck.StartTLS
		addr  string
		host  string
	}{
		{"example.com", chaincheck.NoStartTLS, "example.com:443", "example.com"},
		{"example.com:8443", chaincheck.NoStartTLS, "example.com:8443", "example.com"},
		{"mx.example.com", chaincheck.SMTP, "mx.example.com:25", "mx.example.com"},
		{"mail.example.com", chaincheck.IMAP, "mail.example.com:143", "mail.example.com"},
		{"mail.example.com", chaincheck.POP3, "mail.example.com:110", "mail.example.com"},
		{"2001:db8::1", chaincheck.NoStartTLS, "[2001:db8::1]:443", "2001:db8::1"},
		{"[2001:db8::1]:993", chaincheck.NoStartTLS, "[2001:db8::1]:993", "2001:db8::1"},
	}
	for _, c := range cases {
		addr, host := normalizeAddr(c.arg, c.proto)
		if addr != c.addr || host != c.host {
			t.Errorf("normalizeAddr(%q) = %q, %q; want %q, %q", c.arg, addr, host, c.addr, c.host)
		}
	}
}
