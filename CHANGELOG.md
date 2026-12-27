# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- `chaincheck` command: check a live server (`host[:port]`, `-starttls
  smtp|imap|pop3`) or a PEM bundle (`-file`, `-` for stdin), with text or
  JSON output, `-ca` for private roots, `-warn-days`, `-strict` and exit
  codes suitable for monitoring.
- Release binaries for Linux, macOS and Windows (amd64 and arm64) with
  SHA256SUMS.
- `Analyze`: chain order, unrelated and duplicate certificates, sent roots,
  expiry and not-yet-valid, expires-soon warnings, hostname, weak RSA keys
  and SHA-1/MD5 signatures, CA-flagged leaves, missing serverAuth EKU,
  over-long leaf validity and trust verification.
- Missing intermediates are named by following AIA caIssuers URLs through a
  pluggable fetcher (`HTTPIssuerFetcher`).
- `Fetch`: retrieve the chain as sent over TLS, optionally after SMTP, IMAP
  or POP3 STARTTLS.
- `ParsePEM` for PEM bundles and single DER certificates.

[Unreleased]: https://github.com/thanhan92f1/chaincheck/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/chaincheck/releases/tag/v0.1.0
