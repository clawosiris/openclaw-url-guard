# OpenClaw Integration

This guide shows how to install and configure `@llnvd/openclaw-url-guard` with OpenClaw.

## How It Works

This plugin uses OpenClaw's **hook system** to intercept web tool calls:

1. When `web_fetch` or `web_search` is called, the `before_tool_call` hook fires
2. The plugin extracts the URL and checks it against your policy
3. If blocked, the hook returns `{ block: true, blockReason: "..." }`
4. If allowed, the original tool executes normally

This is transparent to the LLM — it uses the standard tools, but they're guarded.

## 1. Install

### From npm

```bash
npm install @llnvd/openclaw-url-guard
```

### From Git (development)

```bash
git clone https://github.com/clawosiris/openclaw-url-guard.git
cd openclaw-url-guard
npm install
npm run build
openclaw plugins install .
```

## 2. Configure Plugin

Add to your OpenClaw config (`~/.openclaw/openclaw.json`):

```json
{
  "plugins": {
    "entries": {
      "openclaw-url-guard": {
        "enabled": true,
        "config": {
          "mode": "allowlist",
          "allowlist": [
            "docs.python.org",
            "developer.mozilla.org",
            "en.wikipedia.org",
            "github.com",
            "stackoverflow.com"
          ],
          "blockPrivateIps": true
        }
      }
    }
  }
}
```

Restart the gateway:

```bash
openclaw gateway restart
```

## 3. Verify Installation

Check that the plugin loaded:

```bash
openclaw status
```

You should see:
```
[url-guard] Registering URL Guard plugin v0.0.x
[url-guard] Mode: allowlist, Allowlist: 5 domains
[url-guard] Hook registered for: web_fetch, web_search
```

## 4. Configuration Options

### Modes

| Mode | Behavior |
|------|----------|
| `allowlist` | Only URLs matching patterns in `allowlist` are allowed |
| `blocklist` | All URLs allowed except those matching `blocklist` |
| `hybrid` | URL must be in `allowlist` AND not in `blocklist` |

### Hostname Patterns

```json
{
  "allowlist": [
    "example.com",       // Exact match
    "*.example.com",     // Any subdomain (not apex)
    "api.github.com"     // Specific subdomain
  ]
}
```

Note: `*.example.com` does NOT match `example.com` itself. Add both if needed.

### Private IP Blocking

```json
{
  "blockPrivateIps": true
}
```

Blocks requests to:
- `127.x.x.x`, `10.x.x.x`, `172.16-31.x.x`, `192.168.x.x`
- `169.254.x.x` (link-local)
- IPv6 equivalents (`::1`, `fc00::`, `fe80::`)

This prevents SSRF attacks targeting internal services.

## 5. Optional: Threat Feeds

Enable URLhaus malware URL database lookups:

```json
{
  "threatFeeds": {
    "urlhaus": true,
    "mode": "fail-open"
  }
}
```

- URLs listed in URLhaus are blocked
- On API failure: `fail-open` allows, `fail-closed` blocks
- Timeout: 5 seconds

## 6. Optional: Trust Scoring

For fine-grained control beyond allow/block:

```json
{
  "scoring": {
    "enabled": true,
    "defaultScore": 0,
    "minScore": -6,
    "rules": [
      { "domain": "github.com", "score": 10, "reason": "highly trusted" },
      { "domain": "*.sketchy.com", "score": -8, "reason": "known bad" }
    ]
  }
}
```

URLs with scores below `minScore` are blocked.

## 7. Logging

```json
{
  "logging": {
    "enabled": true,
    "logBlocked": true,
    "verboseErrors": true
  }
}
```

When enabled, blocked requests are logged with reasons.

## Security Model: Hook vs Tool Wrapper

### Hook Mode (before_tool_call)

The plugin can intercept `web_fetch` and `web_search` via the `before_tool_call` hook. This provides:

- URL validation for `web_fetch` calls
- URL validation if `web_search` includes a `url` parameter
- Limitation: normal `web_search(query=...)` calls pass through without URL checks

Why: the hook fires before the tool executes. For search queries, there is no URL to check yet and URLs appear in the results.

### Tool Wrapper Mode (recommended for full protection)

For complete URL policy enforcement:

1. Disable native tools in your agent config:

```yaml
tools:
  deny:
    - web_fetch
    - web_search
```

2. Use guarded tools provided by this plugin:

- `safe_web_fetch`: enforces policy before fetching
- `safe_web_search`: enforces policy on search, but does not filter URLs that may appear inside arbitrary text fields

### Defense in Depth

For maximum security:

- Use tool wrappers (`safe_web_fetch`, `safe_web_search`)
- Disable native `web_fetch` and `web_search`
- Enable `blockPrivateIps: true` (default)
- Enable SSRF protections: `ssrf.validateDns: true`, `ssrf.validateRedirects: true`

## Troubleshooting

### All URLs blocked

- Check if `mode: allowlist` with empty/narrow allowlist
- Verify the hostname pattern matches (wildcards don't match apex)

### Plugin not loading

- Check `openclaw status` for error messages
- Verify the plugin is in `plugins.entries` with `enabled: true`

### URLs not being checked

- Ensure you're calling `web_fetch`/`web_search` (not other tools)
- Check that the URL parameter is present in the tool call
