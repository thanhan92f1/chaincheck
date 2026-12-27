package chaincheck

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func opts(p *pki) Options {
	return Options{Roots: p.roots, Now: refTime, WarnWithin: 21 * 24 * time.Hour, Hostname: "www.example.com"}
}

func TestGoodChain(t *testing.T) {
	p := newPKI(t)
	r := Analyze([]*x509.Certificate{p.leaf.cert, p.inter.cert}, opts(p))
	if !r.Trusted {
		t.Fatalf("expected trusted chain, findings: %+v", r.Findings)
	}
	if len(r.Findings) != 0 {
		t.Fatalf("expected no findings, got %+v", r.Findings)
	}
	if got := r.MaxSeverity(); got != -1 {
		t.Fatalf("MaxSeverity = %v, want -1", got)
	}
	if len(r.Certificates) != 2 || r.Certificates[0].Subject == "" || !r.Certificates[1].IsCA {
		t.Fatalf("unexpected certificate summary: %+v", r.Certificates)
	}
	if r.Certificates[0].KeyAlgorithm != "ECDSA" || r.Certificates[0].KeyBits != 256 {
		t.Fatalf("key info = %s %d", r.Certificates[0].KeyAlgorithm, r.Certificates[0].KeyBits)
	}
}

func TestEmptyChain(t *testing.T) {
	r := Analyze(nil, Options{})
	requireCode(t, r, CodeEmptyChain)
	if r.MaxSeverity() != Error {
		t.Fatal("empty chain must be an error")
	}
}

func TestRootIncludedIsInfo(t *testing.T) {
	p := newPKI(t)
	r := Analyze([]*x509.Certificate{p.leaf.cert, p.inter.cert, p.root.cert}, opts(p))
	f := requireCode(t, r, CodeRootIncluded)
	if f.Severity != Info || f.Cert != 2 {
		t.Fatalf("root-included finding = %+v", f)
	}
	if !r.Trusted || r.MaxSeverity() != Info {
		t.Fatalf("chain with root should still be trusted and clean: %+v", r.Findings)
	}
}

func TestOutOfOrder(t *testing.T) {
	p := newPKI(t)
	r := Analyze([]*x509.Certificate{p.leaf.cert, p.root.cert, p.inter.cert}, opts(p))
	f := requireCode(t, r, CodeOutOfOrder)
	if f.Severity != Error {
		t.Fatalf("out-of-order must be an error: %+v", f)
	}
	// Go's verifier does not care about order, so the chain still verifies;
	// the order finding is what flags the problem for stricter clients.
	if !r.Trusted {
		t.Fatalf("expected the pool-based verification to succeed: %+v", r.Findings)
	}
}

func TestMissingIntermediateWithoutFetcher(t *testing.T) {
	p := newPKI(t)
	r := Analyze([]*x509.Certificate{p.leaf.cert}, opts(p))
	if r.Trusted {
		t.Fatal("leaf alone must not verify")
	}
	requireCode(t, r, CodeUntrusted)
	forbidCode(t, r, CodeMissingIntermediate)
}

func TestMissingIntermediateFetchedViaAIA(t *testing.T) {
	root := mint(t, certSpec{cn: "AIA Root", ca: true, notAfter: refTime.Add(10 * 365 * 24 * time.Hour)}, nil)
	inter := mint(t, certSpec{cn: "AIA Intermediate", ca: true}, root)
	leaf := mint(t, certSpec{cn: "www.example.com", dns: []string{"www.example.com"}, aia: []string{"http://ca.example.com/broken.der", "http://ca.example.com/inter.der"}}, inter)
	pool := x509.NewCertPool()
	pool.AddCert(root.cert)

	var calls []string
	o := Options{Roots: pool, Now: refTime, Hostname: "www.example.com", FetchIssuer: func(url string) (*x509.Certificate, error) {
		calls = append(calls, url)
		if strings.HasSuffix(url, "inter.der") {
			return inter.cert, nil
		}
		return nil, errors.New("404")
	}}
	r := Analyze([]*x509.Certificate{leaf.cert}, o)
	f := requireCode(t, r, CodeMissingIntermediate)
	if !strings.Contains(f.Message, "AIA Intermediate") {
		t.Fatalf("message should name the intermediate: %s", f.Message)
	}
	forbidCode(t, r, CodeUntrusted)
	if r.Trusted {
		t.Fatal("Trusted must describe the chain as sent")
	}
	if len(r.Fetched) != 1 || r.Fetched[0].Subject != inter.cert.Subject.String() {
		t.Fatalf("Fetched = %+v", r.Fetched)
	}
	if len(calls) != 2 {
		t.Fatalf("expected the broken URL to be tried first, calls = %v", calls)
	}
}

func TestAIAFetchRespectsLimit(t *testing.T) {
	p := newPKI(t)
	n := 0
	o := opts(p)
	o.Roots = x509.NewCertPool() // nothing is trusted, so fetching can never finish
	o.MaxFetch = 2
	o.FetchIssuer = func(string) (*x509.Certificate, error) {
		n++
		return p.inter.cert, nil
	}
	leaf := mint(t, certSpec{cn: "www.example.com", dns: []string{"www.example.com"}, aia: []string{"http://ca.example.com/i.der"}}, p.inter)
	r := Analyze([]*x509.Certificate{leaf.cert}, o)
	requireCode(t, r, CodeUntrusted)
	if n > 2 {
		t.Fatalf("FetchIssuer called %d times, limit 2", n)
	}
}

func TestUnrelatedCertificate(t *testing.T) {
	p := newPKI(t)
	other := mint(t, certSpec{cn: "Other CA", ca: true}, nil)
	r := Analyze([]*x509.Certificate{p.leaf.cert, p.inter.cert, other.cert}, opts(p))
	f := requireCode(t, r, CodeUnrelated)
	if f.Cert != 2 {
		t.Fatalf("unrelated finding should point at cert 2: %+v", f)
	}
	if codes(r)[CodeUnrelated] != 1 {
		t.Fatalf("expected a single unrelated finding: %+v", r.Findings)
	}
}

func TestUnusedCertificateAfterValidChain(t *testing.T) {
	p := newPKI(t)
	other := mint(t, certSpec{cn: "Stray Intermediate", ca: true}, p.root)
	r := Analyze([]*x509.Certificate{p.leaf.cert, p.inter.cert, other.cert}, opts(p))
	f := requireCode(t, r, CodeUnrelated)
	if f.Cert != 2 {
		t.Fatalf("finding = %+v", f)
	}
}

func TestDuplicate(t *testing.T) {
	p := newPKI(t)
	r := Analyze([]*x509.Certificate{p.leaf.cert, p.inter.cert, p.inter.cert}, opts(p))
	f := requireCode(t, r, CodeDuplicate)
	if f.Cert != 2 || f.Severity != Warning {
		t.Fatalf("duplicate finding = %+v", f)
	}
	forbidCode(t, r, CodeOutOfOrder)
	forbidCode(t, r, CodeUnrelated)
}

func TestExpiredLeaf(t *testing.T) {
	p := newPKI(t)
	leaf := mint(t, certSpec{cn: "www.example.com", dns: []string{"www.example.com"}, notBefore: refTime.Add(-90 * 24 * time.Hour), notAfter: refTime.Add(-24 * time.Hour)}, p.inter)
	r := Analyze([]*x509.Certificate{leaf.cert, p.inter.cert}, opts(p))
	f := requireCode(t, r, CodeExpired)
	if f.Cert != 0 || f.Severity != Error {
		t.Fatalf("expired finding = %+v", f)
	}
	forbidCode(t, r, CodeUntrusted)
}

func TestNotYetValid(t *testing.T) {
	p := newPKI(t)
	leaf := mint(t, certSpec{cn: "www.example.com", dns: []string{"www.example.com"}, notBefore: refTime.Add(24 * time.Hour), notAfter: refTime.Add(90 * 24 * time.Hour)}, p.inter)
	r := Analyze([]*x509.Certificate{leaf.cert, p.inter.cert}, opts(p))
	requireCode(t, r, CodeNotYetValid)
}

func TestExpiresSoon(t *testing.T) {
	p := newPKI(t)
	leaf := mint(t, certSpec{cn: "www.example.com", dns: []string{"www.example.com"}, notAfter: refTime.Add(5 * 24 * time.Hour)}, p.inter)
	r := Analyze([]*x509.Certificate{leaf.cert, p.inter.cert}, opts(p))
	f := requireCode(t, r, CodeExpiresSoon)
	if f.Severity != Warning || !strings.Contains(f.Message, "5 days") {
		t.Fatalf("expires-soon finding = %+v", f)
	}

	o := opts(p)
	o.WarnWithin = 0
	forbidCode(t, Analyze([]*x509.Certificate{leaf.cert, p.inter.cert}, o), CodeExpiresSoon)
}

func TestHostnameMismatch(t *testing.T) {
	p := newPKI(t)
	o := opts(p)
	o.Hostname = "mail.example.com"
	r := Analyze([]*x509.Certificate{p.leaf.cert, p.inter.cert}, o)
	requireCode(t, r, CodeHostnameMismatch)

	o.Hostname = "example.com"
	forbidCode(t, Analyze([]*x509.Certificate{p.leaf.cert, p.inter.cert}, o), CodeHostnameMismatch)
}

func TestWeakRSAKey(t *testing.T) {
	p := newPKI(t)
	leaf := mint(t, certSpec{cn: "www.example.com", dns: []string{"www.example.com"}, key: rsaKey(t, 1024)}, p.inter)
	r := Analyze([]*x509.Certificate{leaf.cert, p.inter.cert}, opts(p))
	f := requireCode(t, r, CodeWeakKey)
	if !strings.Contains(f.Message, "1024") {
		t.Fatalf("weak-key message = %s", f.Message)
	}
}

func TestWeakSignature(t *testing.T) {
	rootKey := rsaKey(t, 2048)
	root := mint(t, certSpec{cn: "RSA Root", ca: true, key: rootKey, notAfter: refTime.Add(10 * 365 * 24 * time.Hour)}, nil)
	leafKey := rsaKey(t, 2048)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(9001),
		Subject:               pkix.Name{CommonName: "www.example.com"},
		DNSNames:              []string{"www.example.com"},
		NotBefore:             refTime.Add(-time.Hour),
		NotAfter:              refTime.Add(30 * 24 * time.Hour),
		SignatureAlgorithm:    x509.SHA1WithRSA,
		BasicConstraintsValid: true,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root.cert, leafKey.Public(), root.key)
	if err != nil {
		t.Skipf("this Go version refuses to create SHA-1 certificates: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root.cert)
	r := Analyze([]*x509.Certificate{leaf, root.cert}, Options{Roots: pool, Now: refTime})
	requireCode(t, r, CodeWeakSignature)
}

func TestLeafIsCAAndLongValidity(t *testing.T) {
	p := newPKI(t)
	leaf := mint(t, certSpec{cn: "www.example.com", ca: true, dns: []string{"www.example.com"}, notAfter: refTime.Add(800 * 24 * time.Hour)}, p.inter)
	r := Analyze([]*x509.Certificate{leaf.cert, p.inter.cert}, opts(p))
	requireCode(t, r, CodeLeafIsCA)
	requireCode(t, r, CodeLongValidity)
}

func TestNoServerAuth(t *testing.T) {
	p := newPKI(t)
	leaf := mint(t, certSpec{cn: "www.example.com", dns: []string{"www.example.com"}, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, p.inter)
	r := Analyze([]*x509.Certificate{leaf.cert, p.inter.cert}, opts(p))
	requireCode(t, r, CodeNoServerAuth)
}

func TestUntrustedRoot(t *testing.T) {
	p := newPKI(t)
	o := opts(p)
	o.Roots = x509.NewCertPool()
	r := Analyze([]*x509.Certificate{p.leaf.cert, p.inter.cert}, o)
	requireCode(t, r, CodeUntrusted)
	if r.Trusted {
		t.Fatal("must not be trusted with an empty root pool")
	}
}

func TestReportJSON(t *testing.T) {
	p := newPKI(t)
	r := Analyze([]*x509.Certificate{p.leaf.cert, p.inter.cert, p.root.cert}, opts(p))
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{`"severity":"info"`, `"code":"root-included"`, `"trusted":true`, `"self_signed":true`} {
		if !strings.Contains(s, want) {
			t.Errorf("JSON lacks %s: %s", want, s)
		}
	}
}

func TestSeverityString(t *testing.T) {
	for sev, want := range map[Severity]string{Info: "info", Warning: "warning", Error: "error", Severity(7): "Severity(7)"} {
		if got := sev.String(); got != want {
			t.Errorf("%d.String() = %q, want %q", int(sev), got, want)
		}
	}
}
