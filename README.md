# chaincheck

Find out why "it works in my browser" but `curl`, Java, Python, Postfix or a
payment provider's webhook client rejects your TLS certificate.

chaincheck connects to a server (directly, or after SMTP, IMAP or POP3
STARTTLS), takes the certificate chain exactly as it was sent and reports
the problems that break real clients.

Status: under construction, first release coming soon.

## License

MIT, see [LICENSE](LICENSE).
