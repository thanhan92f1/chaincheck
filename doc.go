// Package chaincheck inspects an X.509 certificate chain the way a TLS
// server presents it and reports the problems that break real clients:
// intermediates sent in the wrong order or not at all, expired or
// not-yet-valid certificates, hostname mismatches, weak keys and
// signatures, duplicated certificates and unnecessary roots.
//
// The analysis is pure: [Analyze] takes parsed certificates and options
// and never touches the network unless [Options.FetchIssuer] is set.
// [Fetch] connects to a server (optionally after SMTP, IMAP or POP3
// STARTTLS) and returns the chain exactly as sent.
package chaincheck
