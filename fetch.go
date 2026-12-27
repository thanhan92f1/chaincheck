package chaincheck

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// StartTLS selects a plaintext protocol to upgrade before the handshake.
type StartTLS string

// Supported STARTTLS protocols.
const (
	NoStartTLS StartTLS = ""
	SMTP       StartTLS = "smtp"
	IMAP       StartTLS = "imap"
	POP3       StartTLS = "pop3"
)

// FetchOptions control [Fetch].
type FetchOptions struct {
	// ServerName is sent as SNI. Empty means the host part of addr.
	ServerName string

	// StartTLS upgrades a plaintext session before the handshake.
	StartTLS StartTLS

	// Timeout bounds the whole exchange. Zero means 10 seconds.
	Timeout time.Duration
}

// Fetch connects to addr ("host:port"), performs a TLS handshake without
// verifying anything and returns the certificates exactly as the server
// sent them, leaf first.
func Fetch(ctx context.Context, addr string, opts FetchOptions) ([]*x509.Certificate, error) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	sni := opts.ServerName
	if sni == "" {
		sni = host
	}

	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}

	if err := startTLS(raw, opts.StartTLS); err != nil {
		return nil, fmt.Errorf("%s STARTTLS: %w", opts.StartTLS, err)
	}

	conn := tls.Client(raw, &tls.Config{
		ServerName: sni,
		// Verification is the point of the analysis, so the handshake
		// must succeed even for broken chains.
		InsecureSkipVerify: true, //nolint:gosec // chain is analysed afterwards
		MinVersion:         tls.VersionTLS10,
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("TLS handshake: %w", err)
	}
	certs := conn.ConnectionState().PeerCertificates
	_ = conn.Close()
	return certs, nil
}

func startTLS(conn net.Conn, proto StartTLS) error {
	if proto == NoStartTLS {
		return nil
	}
	br := bufio.NewReader(conn)
	switch proto {
	case SMTP:
		if _, err := smtpReply(br, "220"); err != nil {
			return err
		}
		if _, err := io.WriteString(conn, "EHLO chaincheck.invalid\r\n"); err != nil {
			return err
		}
		lines, err := smtpReply(br, "250")
		if err != nil {
			return err
		}
		offered := false
		for _, l := range lines {
			if strings.EqualFold(strings.TrimSpace(l), "STARTTLS") {
				offered = true
			}
		}
		if !offered {
			return errors.New("server does not offer STARTTLS")
		}
		if _, err := io.WriteString(conn, "STARTTLS\r\n"); err != nil {
			return err
		}
		_, err = smtpReply(br, "220")
		return err
	case IMAP:
		greet, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if !strings.HasPrefix(greet, "* OK") {
			return fmt.Errorf("unexpected greeting %q", strings.TrimSpace(greet))
		}
		if _, err := io.WriteString(conn, "a1 STARTTLS\r\n"); err != nil {
			return err
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return err
			}
			if strings.HasPrefix(line, "a1 ") {
				if strings.HasPrefix(line, "a1 OK") {
					return nil
				}
				return fmt.Errorf("server refused: %q", strings.TrimSpace(line))
			}
		}
	case POP3:
		greet, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if !strings.HasPrefix(greet, "+OK") {
			return fmt.Errorf("unexpected greeting %q", strings.TrimSpace(greet))
		}
		if _, err := io.WriteString(conn, "STLS\r\n"); err != nil {
			return err
		}
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if !strings.HasPrefix(line, "+OK") {
			return fmt.Errorf("server refused: %q", strings.TrimSpace(line))
		}
		return nil
	default:
		return fmt.Errorf("unsupported protocol %q", string(proto))
	}
}

// smtpReply reads one possibly multi-line SMTP reply and checks its code.
// It returns the text of each line without the code.
func smtpReply(br *bufio.Reader, want string) ([]string, error) {
	var lines []string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if len(line) < 3 {
			return nil, fmt.Errorf("malformed reply %q", line)
		}
		if line[:3] != want {
			return nil, fmt.Errorf("expected %s, got %q", want, line)
		}
		text := ""
		if len(line) > 4 {
			text = line[4:]
		}
		lines = append(lines, text)
		if len(line) == 3 || line[3] == ' ' {
			return lines, nil
		}
	}
}

// ParsePEM decodes every CERTIFICATE block in data, keeping their order.
// DER input (a single certificate) is accepted too.
func ParsePEM(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate %d: %w", len(certs), err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		c, err := x509.ParseCertificate(data)
		if err != nil {
			return nil, errors.New("no PEM certificates found and input is not DER")
		}
		certs = append(certs, c)
	}
	return certs, nil
}

// HTTPIssuerFetcher returns a function suitable for Options.FetchIssuer.
// It downloads DER or PEM certificates over HTTP(S), refusing bodies
// larger than 64 KiB.
func HTTPIssuerFetcher(client *http.Client) func(string) (*x509.Certificate, error) {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return func(url string) (*x509.Certificate, error) {
		if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
			return nil, fmt.Errorf("unsupported AIA URL %q", url)
		}
		resp, err := client.Get(url) //nolint:noctx // bounded by client timeout
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if err != nil {
			return nil, err
		}
		certs, err := ParsePEM(body)
		if err != nil {
			return nil, fmt.Errorf("GET %s: %w (PKCS#7 bundles are not supported)", url, err)
		}
		return certs[0], nil
	}
}
