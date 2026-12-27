package chaincheck

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// serverCert builds a tls.Certificate that presents chain (leaf first).
func serverCert(leaf *issuedCert, chain ...*x509.Certificate) tls.Certificate {
	tc := tls.Certificate{PrivateKey: leaf.key, Leaf: leaf.cert}
	tc.Certificate = append(tc.Certificate, leaf.cert.Raw)
	for _, c := range chain {
		tc.Certificate = append(tc.Certificate, c.Raw)
	}
	return tc
}

// serve accepts one connection, runs preamble on the plaintext stream and
// then completes a TLS handshake.
func serve(t *testing.T, cert tls.Certificate, preamble func(c net.Conn, br *bufio.Reader) bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if preamble != nil && !preamble(c, bufio.NewReader(c)) {
			return
		}
		s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		_ = s.Handshake()
		_ = s.Close()
	}()
	return ln.Addr().String()
}

func expect(br *bufio.Reader, want string) bool {
	line, err := br.ReadString('\n')
	return err == nil && strings.TrimSpace(line) == want
}

func TestFetchPlainTLS(t *testing.T) {
	p := newPKI(t)
	addr := serve(t, serverCert(p.leaf, p.inter.cert), nil)
	certs, err := Fetch(context.Background(), addr, FetchOptions{ServerName: "www.example.com", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 2 || !certs[0].Equal(p.leaf.cert) || !certs[1].Equal(p.inter.cert) {
		t.Fatalf("got %d certificates in the wrong order", len(certs))
	}
}

func TestFetchSMTPStartTLS(t *testing.T) {
	p := newPKI(t)
	addr := serve(t, serverCert(p.leaf, p.inter.cert), func(c net.Conn, br *bufio.Reader) bool {
		_, _ = c.Write([]byte("220 mx.example.com ESMTP\r\n"))
		line, _ := br.ReadString('\n')
		if !strings.HasPrefix(line, "EHLO ") {
			return false
		}
		_, _ = c.Write([]byte("250-mx.example.com\r\n250-PIPELINING\r\n250-STARTTLS\r\n250 8BITMIME\r\n"))
		if !expect(br, "STARTTLS") {
			return false
		}
		_, _ = c.Write([]byte("220 2.0.0 Ready to start TLS\r\n"))
		return true
	})
	certs, err := Fetch(context.Background(), addr, FetchOptions{ServerName: "www.example.com", StartTLS: SMTP})
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 2 {
		t.Fatalf("got %d certificates", len(certs))
	}
}

func TestFetchSMTPWithoutStartTLS(t *testing.T) {
	p := newPKI(t)
	addr := serve(t, serverCert(p.leaf), func(c net.Conn, br *bufio.Reader) bool {
		_, _ = c.Write([]byte("220 mx.example.com ESMTP\r\n"))
		_, _ = br.ReadString('\n')
		_, _ = c.Write([]byte("250-mx.example.com\r\n250 SIZE 1000\r\n"))
		return false
	})
	_, err := Fetch(context.Background(), addr, FetchOptions{StartTLS: SMTP, Timeout: 5 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "does not offer STARTTLS") {
		t.Fatalf("err = %v", err)
	}
}

func TestFetchIMAPStartTLS(t *testing.T) {
	p := newPKI(t)
	addr := serve(t, serverCert(p.leaf, p.inter.cert), func(c net.Conn, br *bufio.Reader) bool {
		_, _ = c.Write([]byte("* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n"))
		if !expect(br, "a1 STARTTLS") {
			return false
		}
		_, _ = c.Write([]byte("a1 OK Begin TLS negotiation now\r\n"))
		return true
	})
	certs, err := Fetch(context.Background(), addr, FetchOptions{ServerName: "www.example.com", StartTLS: IMAP})
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 2 {
		t.Fatalf("got %d certificates", len(certs))
	}
}

func TestFetchPOP3StartTLS(t *testing.T) {
	p := newPKI(t)
	addr := serve(t, serverCert(p.leaf, p.inter.cert), func(c net.Conn, br *bufio.Reader) bool {
		_, _ = c.Write([]byte("+OK POP3 ready\r\n"))
		if !expect(br, "STLS") {
			return false
		}
		_, _ = c.Write([]byte("+OK Begin TLS\r\n"))
		return true
	})
	if _, err := Fetch(context.Background(), addr, FetchOptions{ServerName: "www.example.com", StartTLS: POP3}); err != nil {
		t.Fatal(err)
	}
}

func TestFetchPOP3Refused(t *testing.T) {
	p := newPKI(t)
	addr := serve(t, serverCert(p.leaf), func(c net.Conn, br *bufio.Reader) bool {
		_, _ = c.Write([]byte("+OK POP3 ready\r\n"))
		_, _ = br.ReadString('\n')
		_, _ = c.Write([]byte("-ERR not supported\r\n"))
		return false
	})
	_, err := Fetch(context.Background(), addr, FetchOptions{StartTLS: POP3, Timeout: 5 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("err = %v", err)
	}
}

func TestFetchBadAddress(t *testing.T) {
	if _, err := Fetch(context.Background(), "no-port", FetchOptions{}); err == nil {
		t.Fatal("expected an error for an address without a port")
	}
}

func TestSMTPReplyMultiline(t *testing.T) {
	br := bufio.NewReader(strings.NewReader("250-first\r\n250-STARTTLS\r\n250 last\r\n"))
	lines, err := smtpReply(br, "250")
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 3 || lines[1] != "STARTTLS" || lines[2] != "last" {
		t.Fatalf("lines = %q", lines)
	}
	if _, err := smtpReply(bufio.NewReader(strings.NewReader("554 go away\r\n")), "220"); err == nil {
		t.Fatal("expected an error for the wrong code")
	}
	if _, err := smtpReply(bufio.NewReader(strings.NewReader("22\r\n")), "220"); err == nil {
		t.Fatal("expected an error for a short line")
	}
}

func pemOf(certs ...*x509.Certificate) []byte {
	var b []byte
	for _, c := range certs {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return b
}

func TestParsePEM(t *testing.T) {
	p := newPKI(t)
	data := append([]byte("# comment\n"), pemOf(p.leaf.cert)...)
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}})...)
	data = append(data, pemOf(p.inter.cert)...)
	certs, err := ParsePEM(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 2 || !certs[1].Equal(p.inter.cert) {
		t.Fatalf("got %d certificates", len(certs))
	}

	der, err := ParsePEM(p.leaf.cert.Raw)
	if err != nil || len(der) != 1 {
		t.Fatalf("DER input: %v", err)
	}
	if _, err := ParsePEM([]byte("garbage")); err == nil {
		t.Fatal("expected an error for garbage input")
	}
	bad := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0x01}})
	if _, err := ParsePEM(bad); err == nil {
		t.Fatal("expected an error for a corrupt certificate")
	}
}

func TestHTTPIssuerFetcher(t *testing.T) {
	p := newPKI(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/der", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(p.inter.cert.Raw) })
	mux.HandleFunc("/pem", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(pemOf(p.inter.cert)) })
	mux.HandleFunc("/junk", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	fetch := HTTPIssuerFetcher(srv.Client())
	for _, path := range []string{"/der", "/pem"} {
		c, err := fetch(srv.URL + path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if !c.Equal(p.inter.cert) {
			t.Fatalf("%s: wrong certificate", path)
		}
	}
	if _, err := fetch(srv.URL + "/missing"); err == nil {
		t.Fatal("expected an error for 404")
	}
	if _, err := fetch(srv.URL + "/junk"); err == nil || !strings.Contains(err.Error(), "PKCS#7") {
		t.Fatalf("junk body: err = %v", err)
	}
	if _, err := fetch("ldap://ca.example.com/cn=ca"); err == nil {
		t.Fatal("expected an error for a non-HTTP URL")
	}
}
