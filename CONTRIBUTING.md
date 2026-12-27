# Contributing

Thanks for your interest in chaincheck.

## Ground rules

* The library and CLI use only the Go standard library and should stay that
  way unless there is a very strong reason.
* Tests must not touch the internet. Certificates are minted inside the
  tests (see `helpers_test.go`) and servers listen on `127.0.0.1`.
* Use the reserved names `example.com`, `example.net` and `example.org` and
  the documentation ranges `192.0.2.0/24` and `2001:db8::/32` in docs and
  tests.
* Every new finding needs a stable code (a `Code*` constant), a severity
  that matches how real clients behave, and a test that triggers it.

## Development

```sh
go vet ./...
go test -race ./...
golangci-lint run
```

CI runs the tests on Linux and Windows with Go 1.22, 1.23 and the latest
stable release. macOS binaries are cross-compiled; there is no macOS test
job because hosted macOS runners are scarce and kept CI waiting for hours.

## Pull requests

Keep pull requests focused, describe the motivation, and update
`CHANGELOG.md` under "Unreleased".
