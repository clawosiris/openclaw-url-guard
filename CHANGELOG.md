# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-03-08

### Added
- URLhaus integration for real-time malicious URL detection
- Hybrid mode combining allowlist + blocklist + threat intel
- SSRF protection blocking private/internal IP ranges
- Comprehensive E2E and integration test suites
- `URLHAUS_FIXTURE_FILE` env var for deterministic testing
- Domain pattern matching with wildcard support (e.g., `*.example.com`)

### Changed
- Improved error messages with actionable guidance
- Better URL normalization handling

### Security
- Block requests to private IP ranges (10.x, 172.16-31.x, 192.168.x, 127.x)
- Block requests to link-local and metadata endpoints (169.254.x, cloud metadata IPs)

## [0.1.0] - 2026-03-01

### Added
- Initial release
- Allowlist mode: only permit URLs matching configured patterns
- Blocklist mode: block URLs matching configured patterns
- Support for `web_fetch` and `web_search` tool filtering
- Configuration via OpenClaw plugin config

[Unreleased]: https://codeberg.org/llnvd/openclaw-url-guard/compare/v0.2.0...HEAD
[0.2.0]: https://codeberg.org/llnvd/openclaw-url-guard/compare/v0.1.0...v0.2.0
[0.1.0]: https://codeberg.org/llnvd/openclaw-url-guard/releases/tag/v0.1.0
