package chaincheck

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"time"
)

// Severity orders findings from informational to fatal.
type Severity int

// Severity levels. Error findings mean some clients will reject the chain.
const (
	Info Severity = iota
	Warning
	Error
)

func (s Severity) String() string {
	switch s {
	case Info:
		return "info"
	case Warning:
		return "warning"
	case Error:
		return "error"
	default:
		return fmt.Sprintf("Severity(%d)", int(s))
	}
}

// MarshalText renders the severity as its lower-case name.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText parses the names produced by MarshalText.
func (s *Severity) UnmarshalText(b []byte) error {
	switch string(b) {
	case "info":
		*s = Info
	case "warning":
		*s = Warning
	case "error":
		*s = Error
	default:
		return fmt.Errorf("unknown severity %q", b)
	}
	return nil
}

// Finding codes. They are stable and meant for scripting.
const (
	CodeEmptyChain          = "empty-chain"
	CodeExpired             = "expired"
	CodeNotYetValid         = "not-yet-valid"
	CodeExpiresSoon         = "expires-soon"
	CodeHostnameMismatch    = "hostname-mismatch"
	CodeOutOfOrder          = "out-of-order"
	CodeUnrelated           = "unrelated-certificate"
	CodeDuplicate           = "duplicate-certificate"
	CodeRootIncluded        = "root-included"
	CodeMissingIntermediate = "missing-intermediate"
	CodeUntrusted           = "untrusted"
	CodeWeakKey             = "weak-key"
	CodeWeakSignature       = "weak-signature"
	CodeLeafIsCA            = "leaf-is-ca"
	CodeLongValidity        = "long-validity"
	CodeNoServerAuth        = "no-server-auth"
)

// Finding is one problem (or noteworthy fact) about the chain.
type Finding struct {
	Severity Severity `json:"severity"`
	Code     string   `json:"code"`

	// Cert is the zero-based position of the certificate in the presented
	// chain the finding refers to, or -1 when it concerns the whole chain.
	Cert    int    `json:"cert"`
	Message string `json:"message"`
}

// CertInfo summarises one presented certificate.
type CertInfo struct {
	Subject      string    `json:"subject"`
	Issuer       string    `json:"issuer"`
	Serial       string    `json:"serial"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	DNSNames     []string  `json:"dns_names,omitempty"`
	IsCA         bool      `json:"is_ca"`
	SelfSigned   bool      `json:"self_signed"`
	KeyAlgorithm string    `json:"key_algorithm"`
	KeyBits      int       `json:"key_bits"`
	SigAlgorithm string    `json:"signature_algorithm"`
}

// Report is the result of [Analyze].
type Report struct {
	Certificates []CertInfo `json:"certificates"`

	// Fetched lists issuers that were not sent by the server but were
	// retrieved through the Authority Information Access extension.
	Fetched []CertInfo `json:"fetched,omitempty"`

	// Trusted reports whether the leaf verifies to a root in Options.Roots
	// (or the system pool) using only the certificates the server sent.
	Trusted  bool      `json:"trusted"`
	Findings []Finding `json:"findings"`
}

// MaxSeverity returns the highest severity among the findings, or -1 when
// there are none.
func (r *Report) MaxSeverity() Severity {
	top := Severity(-1)
	for _, f := range r.Findings {
		if f.Severity > top {
			top = f.Severity
		}
	}
	return top
}

// Options control [Analyze].
type Options struct {
	// Hostname, when set, is checked against the leaf's SAN entries.
	Hostname string

	// Roots is the trust store. Nil means the system pool.
	Roots *x509.CertPool

	// Now is the reference time. Zero means time.Now().
	Now time.Time

	// WarnWithin raises an expires-soon warning for certificates expiring
	// within this duration. Zero disables the warning.
	WarnWithin time.Duration

	// FetchIssuer, when set, is used to download a missing issuer from an
	// AIA caIssuers URL so the report can name what the server forgot to
	// send. It is called at most MaxFetch times.
	FetchIssuer func(url string) (*x509.Certificate, error)

	// MaxFetch bounds FetchIssuer calls. Zero means 3.
	MaxFetch int
}

// maxLeafValidity is the CA/Browser Forum limit for publicly trusted TLS
// certificates issued since 2020-09-01.
const maxLeafValidity = 398 * 24 * time.Hour

// Analyze inspects chain, which must be in the order the server sent it
// (leaf first).
func Analyze(chain []*x509.Certificate, opts Options) *Report {
	r := &Report{Certificates: make([]CertInfo, 0, len(chain)), Findings: []Finding{}}
	if len(chain) == 0 {
		r.add(Error, CodeEmptyChain, -1, "no certificates were presented")
		return r
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	for _, c := range chain {
		r.Certificates = append(r.Certificates, describe(c))
	}

	checkDuplicates(r, chain)
	checkOrder(r, chain)
	checkValidity(r, chain, now, opts.WarnWithin)
	checkCrypto(r, chain)
	checkLeaf(r, chain[0], opts.Hostname)
	checkTrust(r, chain, now, opts)
	return r
}

func (r *Report) add(sev Severity, code string, cert int, format string, args ...any) {
	r.Findings = append(r.Findings, Finding{Severity: sev, Code: code, Cert: cert, Message: fmt.Sprintf(format, args...)})
}

func (r *Report) has(code string, cert int) bool {
	for _, f := range r.Findings {
		if f.Code == code && f.Cert == cert {
			return true
		}
	}
	return false
}

func describe(c *x509.Certificate) CertInfo {
	algo, bits := keyInfo(c)
	return CertInfo{
		Subject:      c.Subject.String(),
		Issuer:       c.Issuer.String(),
		Serial:       c.SerialNumber.Text(16),
		NotBefore:    c.NotBefore.UTC(),
		NotAfter:     c.NotAfter.UTC(),
		DNSNames:     c.DNSNames,
		IsCA:         c.IsCA,
		SelfSigned:   isSelfSigned(c),
		KeyAlgorithm: algo,
		KeyBits:      bits,
		SigAlgorithm: c.SignatureAlgorithm.String(),
	}
}

func keyInfo(c *x509.Certificate) (string, int) {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize
	default:
		return c.PublicKeyAlgorithm.String(), 0
	}
}

func isSelfSigned(c *x509.Certificate) bool {
	if !bytes.Equal(c.RawIssuer, c.RawSubject) {
		return false
	}
	return c.CheckSignatureFrom(c) == nil
}

// issued reports whether child carries a valid signature from parent.
func issued(child, parent *x509.Certificate) bool {
	if !bytes.Equal(child.RawIssuer, parent.RawSubject) {
		return false
	}
	return child.CheckSignatureFrom(parent) == nil
}

func checkDuplicates(r *Report, chain []*x509.Certificate) {
	for i := range chain {
		for j := 0; j < i; j++ {
			if chain[i].Equal(chain[j]) {
				r.add(Warning, CodeDuplicate, i, "certificate %d is a duplicate of certificate %d", i, j)
				break
			}
		}
	}
}

func checkOrder(r *Report, chain []*x509.Certificate) {
	for i := 0; i+1 < len(chain); i++ {
		child, next := chain[i], chain[i+1]
		if child.Equal(next) || issued(child, next) {
			continue
		}
		if isSelfSigned(child) {
			// A root in the middle of a chain: everything after it is noise.
			r.add(Error, CodeOutOfOrder, i+1, "certificate %d follows a self-signed certificate and is not needed", i+1)
			continue
		}
		found := -1
		for j := range chain {
			if j != i && !chain[j].Equal(child) && issued(child, chain[j]) {
				found = j
				break
			}
		}
		if found >= 0 {
			r.add(Error, CodeOutOfOrder, i, "certificate %d (%s) is issued by certificate %d, but certificate %d follows it", i, child.Subject.CommonName, found, i+1)
		} else {
			r.add(Error, CodeUnrelated, i+1, "certificate %d (%s) did not issue certificate %d (%s)", i+1, next.Subject.CommonName, i, child.Subject.CommonName)
		}
	}
	// Certificates that issued nothing in the chain are dead weight.
	for j := 1; j < len(chain); j++ {
		used := false
		for i := range chain {
			if i != j && !chain[i].Equal(chain[j]) && issued(chain[i], chain[j]) {
				used = true
				break
			}
		}
		if !used && !isSelfSigned(chain[j]) && !r.has(CodeUnrelated, j) && !r.has(CodeOutOfOrder, j) {
			dup := false
			for k := 0; k < j; k++ {
				if chain[k].Equal(chain[j]) {
					dup = true
				}
			}
			if !dup {
				r.add(Warning, CodeUnrelated, j, "certificate %d (%s) did not issue any other certificate in the chain", j, chain[j].Subject.CommonName)
			}
		}
	}
	last := chain[len(chain)-1]
	if len(chain) > 1 && isSelfSigned(last) {
		r.add(Info, CodeRootIncluded, len(chain)-1, "the self-signed root %q is sent; clients ignore it, so it only adds bytes to every handshake", last.Subject.CommonName)
	}
}

func checkValidity(r *Report, chain []*x509.Certificate, now time.Time, warn time.Duration) {
	for i, c := range chain {
		switch {
		case now.After(c.NotAfter):
			r.add(Error, CodeExpired, i, "certificate %d (%s) expired on %s", i, c.Subject.CommonName, c.NotAfter.UTC().Format(time.RFC3339))
		case now.Before(c.NotBefore):
			r.add(Error, CodeNotYetValid, i, "certificate %d (%s) is not valid until %s", i, c.Subject.CommonName, c.NotBefore.UTC().Format(time.RFC3339))
		case warn > 0 && c.NotAfter.Sub(now) < warn:
			days := int(c.NotAfter.Sub(now).Hours() / 24)
			r.add(Warning, CodeExpiresSoon, i, "certificate %d (%s) expires in %d days (%s)", i, c.Subject.CommonName, days, c.NotAfter.UTC().Format(time.RFC3339))
		}
	}
}

func checkCrypto(r *Report, chain []*x509.Certificate) {
	for i, c := range chain {
		algo, bits := keyInfo(c)
		if algo == "RSA" && bits < 2048 {
			r.add(Error, CodeWeakKey, i, "certificate %d uses a %d-bit RSA key; 2048 bits is the minimum", i, bits)
		}
		if isSelfSigned(c) {
			// Signatures on trust anchors are not checked by clients.
			continue
		}
		switch c.SignatureAlgorithm {
		case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
			r.add(Error, CodeWeakSignature, i, "certificate %d is signed with %s, which modern clients reject", i, c.SignatureAlgorithm)
		}
	}
}

func checkLeaf(r *Report, leaf *x509.Certificate, hostname string) {
	if leaf.IsCA {
		r.add(Warning, CodeLeafIsCA, 0, "the leaf certificate has the CA flag set")
	}
	if len(leaf.ExtKeyUsage) > 0 {
		ok := false
		for _, u := range leaf.ExtKeyUsage {
			if u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny {
				ok = true
			}
		}
		if !ok {
			r.add(Error, CodeNoServerAuth, 0, "the leaf certificate's extended key usage does not allow TLS server authentication")
		}
	}
	if leaf.NotAfter.Sub(leaf.NotBefore) > maxLeafValidity && !isSelfSigned(leaf) {
		r.add(Warning, CodeLongValidity, 0, "the leaf is valid for %d days; publicly trusted certificates are limited to 398", int(leaf.NotAfter.Sub(leaf.NotBefore).Hours()/24))
	}
	if hostname != "" {
		if err := leaf.VerifyHostname(hostname); err != nil {
			r.add(Error, CodeHostnameMismatch, 0, "%v", err)
		}
	}
}

func checkTrust(r *Report, chain []*x509.Certificate, now time.Time, opts Options) {
	leaf := chain[0]
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	vo := x509.VerifyOptions{
		Roots:         opts.Roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	_, err := leaf.Verify(vo)
	if err == nil {
		r.Trusted = true
		return
	}
	var ua x509.UnknownAuthorityError
	if !errors.As(err, &ua) {
		// Expiry and similar problems are already reported individually.
		var inv x509.CertificateInvalidError
		if errors.As(err, &inv) && (inv.Reason == x509.Expired) {
			return
		}
		r.add(Error, CodeUntrusted, -1, "chain does not verify: %v", err)
		return
	}
	if opts.FetchIssuer != nil {
		if fetched := completeChain(chain, vo, opts); fetched != nil {
			for _, c := range fetched {
				r.Fetched = append(r.Fetched, describe(c))
				r.add(Error, CodeMissingIntermediate, -1, "the server does not send the intermediate %q; clients without AIA fetching (most non-browser clients) will fail", c.Subject.CommonName)
			}
			return
		}
	}
	r.add(Error, CodeUntrusted, -1, "chain does not verify to a trusted root: %v", err)
}

// completeChain follows caIssuers URLs from the top of the presented chain
// until the leaf verifies. It returns the fetched certificates, or nil when
// the chain could not be completed.
func completeChain(chain []*x509.Certificate, vo x509.VerifyOptions, opts Options) []*x509.Certificate {
	limit := opts.MaxFetch
	if limit <= 0 {
		limit = 3
	}
	top := topOfChain(chain)
	var fetched []*x509.Certificate
	for n := 0; n < limit; n++ {
		if len(top.IssuingCertificateURL) == 0 {
			return nil
		}
		var next *x509.Certificate
		for _, u := range top.IssuingCertificateURL {
			c, err := opts.FetchIssuer(u)
			if err == nil && c != nil && issued(top, c) {
				next = c
				break
			}
		}
		if next == nil {
			return nil
		}
		fetched = append(fetched, next)
		vo.Intermediates.AddCert(next)
		if _, err := chain[0].Verify(vo); err == nil {
			return fetched
		}
		top = next
	}
	return nil
}

// topOfChain walks issuer links from the leaf through the presented
// certificates and returns the last one reached.
func topOfChain(chain []*x509.Certificate) *x509.Certificate {
	cur := chain[0]
	seen := map[*x509.Certificate]bool{cur: true}
	for {
		var next *x509.Certificate
		for _, c := range chain {
			if !seen[c] && issued(cur, c) {
				next = c
				break
			}
		}
		if next == nil {
			return cur
		}
		seen[next] = true
		cur = next
	}
}
