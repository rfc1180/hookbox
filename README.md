# hookbox

[![CI](https://github.com/rfc1180/hookbox/actions/workflows/ci.yml/badge.svg)](https://github.com/rfc1180/hookbox/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency Go CLI to catch, inspect, store, and replay webhooks locally.

```text
$ hookbox --port 8787 --hmac-secret whsec_demo --forward http://localhost:3000/webhook
hookbox listening on http://127.0.0.1:8787
  store:   webhooks.jsonl
  forward: http://localhost:3000/webhook
  hmac:    X-Hub-Signature-256 (HMAC-SHA256)

#1  14:22:08  POST /webhooks/github  (128B)  [HMAC: valid]
  Content-Type: application/json
  X-GitHub-Event: push
  X-Hub-Signature-256: sha256=8f4c...
  {
    "ref": "refs/heads/main",
    "repository": "acme/api",
    "commits": 3
  }
  forward http://localhost:3000/webhook -> 200 (14ms)
```

## Features

- **Single static binary, zero dependencies** — built purely on the Go standard library.
- **Readable terminal inspector** — colorized method, path, headers, and pretty-printed JSON payloads (honors `NO_COLOR` and `--no-color`).
- **Local JSONL persistence** — appends every webhook to `webhooks.jsonl` with sequential IDs (`#1`, `#2`, ...) that survive restarts.
- **HMAC-SHA256 verification** — constant-time verification for `sha256=<hex>` or bare `<hex>` signatures on any header.
- **Live forwarding, offline replay & curl export** — forward incoming requests live, replay any stored webhook verbatim later, or export any capture as a copy-pasteable `curl` command.

## Install

Download a prebuilt macOS/Linux binary from [GitHub Releases](https://github.com/rfc1180/hookbox/releases/latest), or install with Go:

```bash
# Homebrew (macOS / Linux)
brew install rfc1180/tap/hookbox

# Or Go
go install github.com/rfc1180/hookbox@latest
```

Or build from source:

```bash
git clone https://github.com/rfc1180/hookbox.git
cd hookbox
go build -o hookbox .
```

## Commands

Running bare `hookbox` (or passing flags directly like `hookbox --port 9000`) defaults to `hookbox listen`.

### `hookbox [listen]`

Start a local HTTP server to capture incoming webhooks.

```bash
hookbox [listen] [flags]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--host` | `127.0.0.1` | Bind host |
| `--port` | `8787` | Bind port |
| `--store` | `webhooks.jsonl` | Path to local JSONL store |
| `--forward` | *(none)* | Upstream URL to forward webhooks live |
| `--status` | `200` | HTTP status code returned to webhook senders |
| `--hmac-secret` | *(none)* | Shared secret for HMAC-SHA256 verification |
| `--hmac-header` | `X-Hub-Signature-256` | Header containing the HMAC-SHA256 signature |
| `--no-color` | `false` | Disable ANSI colors |

### `hookbox list`

List captured webhooks in a table (alias: `ls`), with optional method and path-prefix filters.

```bash
hookbox list [--store webhooks.jsonl] [--limit 20] [--method POST] [--path /webhooks] [--no-color]
```

### `hookbox show`

Display full headers and formatted body of a captured webhook by numeric ID or `last` (alias: `inspect`).

```bash
hookbox show <id|last> [--store webhooks.jsonl] [--no-color]
```

### `hookbox replay`

Replay a captured webhook verbatim to a target URL, with optional repeatable `--header` overrides.

```bash
hookbox replay <id|last> --to http://localhost:3000/webhook [--store webhooks.jsonl] [--header "X-Debug: true"]
```

### `hookbox curl`

Export a captured webhook as a properly shell-quoted, copy-pasteable `curl` command (with optional `--to` URL and repeatable `--header` overrides).

```bash
hookbox curl <id|last> [--store webhooks.jsonl] [--to http://localhost:3000/webhook] [--header "X-Debug: true"]
```

## Quick Test

Send the sample payload from [examples/sample-webhook.json](examples/sample-webhook.json) to a running `hookbox` instance:

```bash
curl -X POST http://127.0.0.1:8787/webhooks/billing \
  -H "Content-Type: application/json" \
  --data-binary @examples/sample-webhook.json
```

## Related

- [httpprobe](https://github.com/rfc1180/httpprobe) — concurrent HTTP/API latency profiler & CI SLA gate
- [certwatch](https://github.com/rfc1180/certwatch) — bulk TLS/SSL certificate & expiry monitor

## License

MIT — see [LICENSE](LICENSE).
