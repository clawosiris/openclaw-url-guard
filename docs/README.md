# Documentation

This directory contains the full documentation for `@llnvd/openclaw-url-guard`.

## Guides

- [API Reference](./api-reference.md)
- [Configuration](./configuration.md)
- [Trust Scoring](./scoring.md)
- [Testing](./testing.md)
- [Usage Modes](./usage-modes.md)
- [OpenClaw Integration](./openclaw-integration.md)
- [Deploy Gist (copy/paste)](./DEPLOY_GIST.md)

## Suggested Reading Order

1. [OpenClaw Integration](./openclaw-integration.md)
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
