# Contributing

Thanks for looking at nhi-census. This is a read-only identity census. Changes that add write APIs, auto-remediation, or live network calls in tests will be rejected.

## Development

1. Install Go 1.27.5 or later.
2. `go test ./...`
3. `golangci-lint run ./...`
4. `make demo`

Use synthetic data only. Do not commit employer, customer, or production credentials, account IDs, or exports.

## Pull requests

- Keep collectors behind the `collect.Collector` interface.
- Add table-driven tests, including a negative case for every new risk rule.
- Document any new read permission the collector needs.
- Do not add live API calls to CI.

## Commit style

Write imperative, specific commit messages. One logical change per commit when practical.
