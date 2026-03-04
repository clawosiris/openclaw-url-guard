# openclaw-url-guard

OpenClaw plugin that guards web tool access with hostname allowlist/blocklist policy.

## Install

```bash
npm install @llnvd/openclaw-url-guard
```

## Quick Start

Add to OpenClaw config (`~/.openclaw/config.yaml`):

```yaml
plugins:
  - name: "@llnvd/openclaw-url-guard"
    config:
      mode: allowlist
      allowlist:
        - docs.python.org
        - developer.mozilla.org
        - en.wikipedia.org
        - github.com
        - stackoverflow.com
```

Use guarded tools in your agent/toolchain:

- `safe_web_fetch`
- `safe_web_search`

Optional threat intel feed settings:

```yaml
plugins:
  - name: "@llnvd/openclaw-url-guard"
    config:
      mode: allowlist
      allowlist:
        - docs.python.org
      threatFeeds:
        urlhaus: true
        mode: fail-open # default: fail-open, alternative: fail-closed
```

URLhaus behavior:

- applies to `safe_web_fetch` only
- runs after local allowlist/blocklist checks pass
- blocks when URLhaus lists the URL
- on URLhaus API/network failure:
  - `fail-open`: allow request
  - `fail-closed`: block request

## Documentation

- [Documentation Index](./docs/README.md)
- [API Reference](./docs/api-reference.md)
- [Configuration](./docs/configuration.md)
- [Usage Modes](./docs/usage-modes.md)
- [OpenClaw Integration](./docs/openclaw-integration.md)

## Development

```bash
npm test
```

See [CONTRIBUTING.md](./CONTRIBUTING.md) for contributor workflow.

## License

MIT
