# Contributing to hookbox

Thanks for your interest in contributing to `hookbox`!

## Guiding Principles

- **Zero external dependencies:** `hookbox` uses only the Go standard library. Please keep `go.mod` free of third-party dependencies.
- **Small, readable, focused code:** Prefer straightforward, idiomatic Go over heavy abstractions.
- **Cross-platform:** Keep CLI behavior consistent across macOS and Linux.

## Local Development

Requires Go 1.22 or newer.

```bash
# Run static analysis
go vet ./...

# Run full test suite with the race detector
go test -v -race ./...

# Build local binary
go build -o hookbox .
```

## Submitting Changes

1. Open an issue first for larger features or behavior changes so we can align on the CLI interface.
2. Create a topic branch from `main` and keep commits atomic with clear messages (e.g. `feat: ...`, `fix: ...`, `test: ...`, `docs: ...`).
3. Add or update tests covering your changes and verify `go vet ./...` and `go test -v -race ./...` pass.
4. Update `README.md` and `CHANGELOG.md` when adding user-facing flags or commands.
