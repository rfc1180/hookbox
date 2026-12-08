# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `hookbox curl <id|last>` command to export captured webhooks as properly shell-quoted, copy-pasteable `curl` commands (with `--to` and repeatable `--header` overrides, plus binary payload support).
- `--method` and `--path` filters for `hookbox list`.
- Colorized forward status output in `hookbox list` honoring both `NO_COLOR` and `--no-color`.
- Sample webhook payload fixture and quick test commands in `examples/`.

## [0.1.0] - 2026-04-01

### Added

- Zero-dependency Go CLI (`hookbox`) built strictly on the Go standard library.
- `hookbox [listen]` HTTP server for capturing, inspecting, storing, and live-forwarding webhooks.
- Local JSONL persistence (`webhooks.jsonl`) with sequential IDs surviving restarts.
- Constant-time HMAC-SHA256 verification (`--hmac-secret`, `--hmac-header`).
- `hookbox list`, `hookbox show <id|last>`, and `hookbox replay <id|last> --to <url>` commands.
