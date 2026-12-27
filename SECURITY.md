# Security policy

## Supported versions

Only the latest released minor version receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/chaincheck/security/advisories/new)
("Report a vulnerability" on the Security tab). Do not open a public issue
for security problems.

Useful details: the chaincheck version, the command line you ran and, if
possible, a PEM bundle that reproduces the problem (certificates are public
data, but please do not attach private keys).

chaincheck talks to servers you point it at and parses certificates and
STARTTLS replies they send, so crashes, hangs or unbounded memory use
triggered by a hostile server are security issues. A wrong verdict (a broken
chain reported as fine) is a bug worth reporting too.
