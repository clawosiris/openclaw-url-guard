# openclaw-url-guard

OpenClaw plugin that guards web tool access with hostname allowlist/blocklist policy.

> ⚠️ **Disclaimer:** This project is a proof of concept (PoC). It is provided "as is" without
> warranty of any kind. We make no guarantees about its security, reliability, or fitness for
> any particular purpose. Use at your own risk.

## Install

### From npm

```bash
npm install @llnvd/openclaw-url-guard
```

### From Git (development)

```bash
git clone https://codeberg.org/llnvd/openclaw-url-guard.git
cd openclaw-url-guard
npm install
npm run build
openclaw plugins install .
```

## Quick Start (Secure Installation)

This plugin provides guarded alternatives to the native `web_fetch` and `web_search` tools.
**For full protection, you must disable the native tools** — otherwise the LLM can bypass
the guard by calling the unprotected tools directly.

Add to OpenClaw config (`~/.openclaw/openclaw.json`):

```json5
{
  // Disable native web tools (required for security)
  "tools": {
    "deny": ["web_fetch", "web_search"]
  },

  // Enable the url-guard plugin
  "plugins": {
    "entries": {
      "@llnvd/openclaw-url-guard": {
        "enabled": true,
        "config": {
          "mode": "allowlist",
          "allowlist": [
            "docs.python.org",
            "developer.mozilla.org",
            "en.wikipedia.org",
            "github.com",
            "stackoverflow.com"
          ]
        }
      }
    }
  }
}
```

This configuration:
1. **Denies** the native `web_fetch` and `web_search` tools (they won't be sent to the LLM)
2. **Enables** the plugin's `safe_web_fetch` and `safe_web_search` as the only web access tools

The guarded tools:
- `safe_web_fetch` — fetches URLs through the policy filter
- `safe_web_search` — searches the web and filters results by policy

> **⚠️ Security Note:** Without `tools.deny`, the native tools remain available and a
> prompt injection attack could instruct the LLM to use `web_fetch` instead of
> `safe_web_fetch`, completely bypassing the guard.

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

## Security Defaults

- only `http://` and `https://` URLs are accepted
- private/internal IP targets are blocked by default (`blockPrivateIps: true`)
- URLhaus lookups time out after 5 seconds to avoid hanging requests
- blocked tool responses are minimal by default; set `logging.verboseErrors: true` for detailed reasons and score metadata

## Trust Scoring (Issue #3)

Optional trust scoring replaces binary allow/block with a score range from `+10` to `-10`.

- `+10` to `+7`: Trusted (always allow, skips threat feed checks)
- `+6` to `+3`: Preferred (allow, still check threat feeds)
- `+2` to `-2`: Neutral
- `-3` to `-6`: Suspicious (allow with warning when logging is enabled)
- `-7` to `-9`: Risky (blocked by default)
- `-10`: Forbidden (always blocked)

Scoring is disabled by default for backward compatibility. Enable it with:

```yaml
plugins:
  - name: "@llnvd/openclaw-url-guard"
    config:
      mode: allowlist
      scoring:
        enabled: true
        defaultScore: 0
        minScore: -6
        rules:
          - domain: github.com
            score: 8
            reason: trusted source
```

## ClawdHub Skill

A companion skill is available on [ClawdHub](https://clawhub.com) that provides agent
instructions for using this plugin:

```bash
clawdhub install url-guard
```

The skill teaches agents how to use `safe_web_fetch` and `safe_web_search` and how to
handle blocked URL responses.

## Documentation

- [Documentation Index](./docs/README.md)
- [OpenClaw Integration](./docs/openclaw-integration.md) — **start here**
- [Agent Installation Guide](./docs/AGENT-INSTALL.md) — for AI agents installing this plugin
- [API Reference](./docs/api-reference.md)
- [Configuration](./docs/configuration.md)
- [Trust Scoring](./docs/scoring.md)
- [Testing](./docs/testing.md)
- [Usage Modes](./docs/usage-modes.md)

## Development

```bash
npm test
```

Run E2E tests only:

```bash
npm run test:e2e
```

Enable live URLhaus network E2E test:

```bash
E2E_NETWORK_TESTS=true npm run test:e2e
```

See [CONTRIBUTING.md](./CONTRIBUTING.md) for contributor workflow.

## CI Pipeline

This project uses Codeberg Actions (Forgejo Actions) for continuous integration.

| Job | Runner | Trigger | Description |
|-----|--------|---------|-------------|
| Lint & Format | `codeberg-tiny` | push, PR | oxlint + prettier |
| Build | `codeberg-tiny` | push, PR | TypeScript compilation |
| Unit Tests | `codeberg-small` | push, PR | Core functionality tests |
| E2E Tests | `codeberg-small` | push, PR | Integration test harness |
| Live Feed Tests | `codeberg-small` | main push only | URLhaus network tests |

Workflow: [`.forgejo/workflows/ci.yaml`](./.forgejo/workflows/ci.yaml)

## License

MIT
