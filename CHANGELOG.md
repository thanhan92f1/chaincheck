# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `Analyze`: chain order, unrelated and duplicate certificates, sent roots,
  expiry and not-yet-valid, expires-soon warnings, hostname, weak RSA keys
  and SHA-1/MD5 signatures, CA-flagged leaves, missing serverAuth EKU,
  over-long leaf validity and trust verification.
- Missing intermediates are named by following AIA caIssuers URLs through a
  pluggable fetcher (`HTTPIssuerFetcher`).
- `Fetch`: retrieve the chain as sent over TLS, optionally after SMTP, IMAP
  or POP3 STARTTLS.
- `ParsePEM` for PEM bundles and single DER certificates.
