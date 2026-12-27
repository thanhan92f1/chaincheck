package chaincheck

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"sync/atomic"
	"testing"
	"time"
)

// refTime is the fixed "now" used by every test.
var refTime = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

var serial atomic.Int64

type certSpec struct {
	cn        string
	ca        bool
	dns       []string
	notBefore time.Time
	notAfter  time.Time
	key       crypto.Signer
	sigAlg    x509.SignatureAlgorithm
	ekus      []x509.ExtKeyUsage
	aia       []string
}

type issuedCert struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func newKey(t *testing.T) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// mint creates a certificate from spec signed by parent (self-signed when
// parent is nil).
func mint(t *testing.T, spec certSpec, parent *issuedCert) *issuedCert {
	t.Helper()
	if spec.key == nil {
		spec.key = newKey(t)
	}
	if spec.notBefore.IsZero() {
		spec.notBefore = refTime.Add(-30 * 24 * time.Hour)
	}
	if spec.notAfter.IsZero() {
		spec.notAfter = refTime.Add(60 * 24 * time.Hour)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial.Add(1)),
		Subject:               pkix.Name{CommonName: spec.cn, Organization: []string{"chaincheck test"}},
		NotBefore:             spec.notBefore,
		NotAfter:              spec.notAfter,
		DNSNames:              spec.dns,
		BasicConstraintsValid: true,
		IsCA:                  spec.ca,
		SignatureAlgorithm:    spec.sigAlg,
		ExtKeyUsage:           spec.ekus,
		IssuingCertificateURL: spec.aia,
	}
	if spec.ca {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		if tmpl.ExtKeyUsage == nil {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
	}
	signerCert, signerKey := tmpl, spec.key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, spec.key.Public(), signerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &issuedCert{cert: c, key: spec.key}
}

// pki is a root, an intermediate and a leaf for www.example.com.
type pki struct {
	root, inter, leaf *issuedCert
	roots             *x509.CertPool
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	root := mint(t, certSpec{cn: "Test Root", ca: true, notAfter: refTime.Add(10 * 365 * 24 * time.Hour)}, nil)
	inter := mint(t, certSpec{cn: "Test Intermediate", ca: true, notAfter: refTime.Add(5 * 365 * 24 * time.Hour)}, root)
	leaf := mint(t, certSpec{cn: "www.example.com", dns: []string{"www.example.com", "example.com"}}, inter)
	pool := x509.NewCertPool()
	pool.AddCert(root.cert)
	return &pki{root: root, inter: inter, leaf: leaf, roots: pool}
}

func rsaKey(t *testing.T, bits int) crypto.Signer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func codes(r *Report) map[string]int {
	m := map[string]int{}
	for _, f := range r.Findings {
		m[f.Code]++
	}
	return m
}

func requireCode(t *testing.T, r *Report, code string) Finding {
	t.Helper()
	for _, f := range r.Findings {
		if f.Code == code {
			return f
		}
	}
	t.Fatalf("expected finding %q, got %+v", code, r.Findings)
	return Finding{}
}

func forbidCode(t *testing.T, r *Report, code string) {
	t.Helper()
	for _, f := range r.Findings {
		if f.Code == code {
			t.Fatalf("unexpected finding %q: %s", code, f.Message)
		}
	}
}
