// Command chaincheck reports problems in the certificate chain a TLS
// server presents, or in a PEM bundle on disk.
package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/thanhan92f1/chaincheck"
)

var version = "dev"

// Exit codes.
const (
	exitOK       = 0
	exitFailure  = 1 // usage, connection or parse error
	exitProblems = 2 // the chain has error findings (or warnings with -strict)
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

type config struct {
	file       string
	serverName string
	startTLS   string
	warnDays   int
	timeout    time.Duration
	jsonOut    bool
	noAIA      bool
	strict     bool
	caFile     string
	showVer    bool
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var cfg config
	fs := flag.NewFlagSet("chaincheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.file, "file", "", "read a PEM bundle (leaf first) instead of connecting; - for stdin")
	fs.StringVar(&cfg.serverName, "servername", "", "SNI and hostname to check (default: the host argument)")
	fs.StringVar(&cfg.startTLS, "starttls", "", "upgrade a plaintext session first: smtp, imap or pop3")
	fs.IntVar(&cfg.warnDays, "warn-days", 21, "warn when a certificate expires within this many days (0 disables)")
	fs.DurationVar(&cfg.timeout, "timeout", 10*time.Second, "connection timeout")
	fs.BoolVar(&cfg.jsonOut, "json", false, "print the report as JSON")
	fs.BoolVar(&cfg.noAIA, "no-aia", false, "do not download missing intermediates to name them")
	fs.BoolVar(&cfg.strict, "strict", false, "exit 2 on warnings as well as errors")
	fs.StringVar(&cfg.caFile, "ca", "", "PEM file with trusted roots (default: system trust store)")
	fs.BoolVar(&cfg.showVer, "version", false, "print the version and exit")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: chaincheck [flags] host[:port]\n       chaincheck [flags] -file bundle.pem\n\nflags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitFailure
	}
	if cfg.showVer {
		fmt.Fprintln(stdout, "chaincheck", version)
		return exitOK
	}
	switch chaincheck.StartTLS(cfg.startTLS) {
	case chaincheck.NoStartTLS, chaincheck.SMTP, chaincheck.IMAP, chaincheck.POP3:
	default:
		fmt.Fprintf(stderr, "chaincheck: -starttls must be smtp, imap or pop3, not %q\n", cfg.startTLS)
		return exitFailure
	}

	certs, hostname, err := loadChain(cfg, fs.Args(), stdin)
	if err != nil {
		fmt.Fprintln(stderr, "chaincheck:", err)
		return exitFailure
	}

	opts := chaincheck.Options{
		Hostname:   hostname,
		WarnWithin: time.Duration(cfg.warnDays) * 24 * time.Hour,
	}
	if cfg.caFile != "" {
		data, err := os.ReadFile(cfg.caFile)
		if err != nil {
			fmt.Fprintln(stderr, "chaincheck:", err)
			return exitFailure
		}
		roots, err := chaincheck.ParsePEM(data)
		if err != nil {
			fmt.Fprintln(stderr, "chaincheck: -ca:", err)
			return exitFailure
		}
		pool := x509.NewCertPool()
		for _, c := range roots {
			pool.AddCert(c)
		}
		opts.Roots = pool
	}
	if !cfg.noAIA {
		opts.FetchIssuer = chaincheck.HTTPIssuerFetcher(nil)
	}

	report := chaincheck.Analyze(certs, opts)
	if cfg.jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(stderr, "chaincheck:", err)
			return exitFailure
		}
	} else {
		printText(stdout, report)
	}

	limit := chaincheck.Error
	if cfg.strict {
		limit = chaincheck.Warning
	}
	if report.MaxSeverity() >= limit {
		return exitProblems
	}
	return exitOK
}

func loadChain(cfg config, args []string, stdin io.Reader) ([]*x509.Certificate, string, error) {
	if cfg.file != "" {
		if len(args) > 0 {
			return nil, "", errors.New("give either -file or a host, not both")
		}
		var (
			data []byte
			err  error
		)
		if cfg.file == "-" {
			data, err = io.ReadAll(stdin)
		} else {
			data, err = os.ReadFile(cfg.file)
		}
		if err != nil {
			return nil, "", err
		}
		certs, err := chaincheck.ParsePEM(data)
		return certs, cfg.serverName, err
	}
	if len(args) != 1 {
		return nil, "", errors.New("expected exactly one host[:port] argument (see -h)")
	}
	addr, host := normalizeAddr(args[0], chaincheck.StartTLS(cfg.startTLS))
	hostname := cfg.serverName
	if hostname == "" {
		hostname = host
	}
	certs, err := chaincheck.Fetch(context.Background(), addr, chaincheck.FetchOptions{
		ServerName: hostname,
		StartTLS:   chaincheck.StartTLS(cfg.startTLS),
		Timeout:    cfg.timeout,
	})
	return certs, hostname, err
}

// normalizeAddr adds the protocol's default port when none is given.
func normalizeAddr(arg string, proto chaincheck.StartTLS) (addr, host string) {
	if h, _, err := net.SplitHostPort(arg); err == nil {
		return arg, h
	}
	port := "443"
	switch proto {
	case chaincheck.SMTP:
		port = "25"
	case chaincheck.IMAP:
		port = "143"
	case chaincheck.POP3:
		port = "110"
	}
	host = strings.TrimSuffix(strings.TrimPrefix(arg, "["), "]")
	return net.JoinHostPort(host, port), host
}

func printText(w io.Writer, r *chaincheck.Report) {
	for i, c := range r.Certificates {
		fmt.Fprintf(w, "%d  %s\n", i, c.Subject)
		fmt.Fprintf(w, "   issuer:  %s\n", c.Issuer)
		fmt.Fprintf(w, "   valid:   %s .. %s\n", c.NotBefore.Format("2006-01-02"), c.NotAfter.Format("2006-01-02"))
		fmt.Fprintf(w, "   key:     %s %d, signed with %s\n", c.KeyAlgorithm, c.KeyBits, c.SigAlgorithm)
	}
	for _, c := range r.Fetched {
		fmt.Fprintf(w, "+  %s (fetched via AIA, not sent by the server)\n", c.Subject)
	}
	fmt.Fprintln(w)
	if r.Trusted {
		fmt.Fprintln(w, "trusted: yes (with the certificates as sent)")
	} else {
		fmt.Fprintln(w, "trusted: no")
	}
	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "no problems found")
		return
	}
	for _, f := range r.Findings {
		fmt.Fprintf(w, "%-7s %-22s %s\n", f.Severity, f.Code, f.Message)
	}
}
