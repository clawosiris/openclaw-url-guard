# Documentation

This directory contains the full documentation for `@llnvd/openclaw-url-guard`.

## ⚠️ Security: Required Setup

This plugin provides *alternative* tools (`safe_web_fetch`, `safe_web_search`).
**You must also deny the native tools** to prevent prompt injection bypass.

See [OpenClaw Integration](./openclaw-integration.md) for the secure setup.

## Guides

- [OpenClaw Integration](./openclaw-integration.md) — **start here for secure setup**
- [Agent Installation Guide](./AGENT-INSTALL.md) — for AI agents installing this plugin
- [Configuration](./configuration.md)
- [Usage Modes](./usage-modes.md)
- [Trust Scoring](./scoring.md)
- [Testing](./testing.md)
- [API Reference](./api-reference.md)
- [Deploy Gist (copy/paste)](./DEPLOY_GIST.md)

## Suggested Reading Order

1. [OpenClaw Integration](./openclaw-integration.md) — secure installation
2. [Configuration](./configuration.md)
3. [Usage Modes](./usage-modes.md)
4. [Trust Scoring](./scoring.md)
5. [Testing](./testing.md)
6. [API Reference](./api-reference.md)

## Scope

These docs describe current behavior implemented in `src/`.
Pattern support is:

- exact hostnames (`example.com`)
- wildcard subdomains (`*.example.com`)

Regex and `**.example.com` patterns are not currently implemented.
