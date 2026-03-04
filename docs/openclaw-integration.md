# OpenClaw Integration

This guide shows how to install and wire `@llnvd/openclaw-url-guard` into OpenClaw.

## 1. Install

```bash
npm install @llnvd/openclaw-url-guard
```

## 2. Configure Plugin

Add to your OpenClaw config (commonly `~/.openclaw/config.yaml`):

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

## 3. Use Guarded Tools

The plugin provides:

- `safe_web_fetch`
- `safe_web_search`

Integration model:

1. Agent calls `safe_web_fetch` or `safe_web_search`.
2. Plugin evaluates hostname policy.
3. If allowed, plugin calls native `web_fetch` or `web_search` through `ctx.runtime.tools.invoke(...)`.
4. If blocked, plugin returns a structured block response (fetch) or filters blocked results (search).

## 4. Optional URLhaus Checks

Enable URLhaus lookups for `safe_web_fetch`:

```yaml
plugins:
  - name: "@llnvd/openclaw-url-guard"
    config:
      mode: allowlist
      allowlist:
        - "*.example.com"
      threatFeeds:
        urlhaus: true
```

Behavior notes:

- URLhaus is queried only after local allow/block policy permits the URL.
- If URLhaus lookup fails, fetch is not blocked solely for feed unavailability.
- If URLhaus indicates listing, fetch is blocked with feed-provided reason.

## 5. Optional Logging

```yaml
plugins:
  - name: "@llnvd/openclaw-url-guard"
    config:
      mode: blocklist
      blocklist:
        - "*.malware.test"
      logging:
        enabled: true
        logBlocked: true
```

Logging behavior:

- `safe_web_fetch` logs blocked URLs with `logger.warn`.
- `safe_web_search` logs filtered results with `logger.info`.

## 6. Validate Setup

Quick validation steps:

1. Call `safe_web_fetch` on an allowed URL and confirm successful fetch.
2. Call `safe_web_fetch` on a blocked URL and confirm structured error.
3. Call `safe_web_search` and verify blocked hostnames are removed from results.

## Troubleshooting

- All URLs blocked unexpectedly:
  - check if `mode: allowlist` is active with an empty or too narrow allowlist.
- Expected wildcard not matching:
  - `*.example.com` does not match `example.com`; add apex separately if needed.
- No logs emitted:
  - confirm `logging.enabled: true`.
