# Agent Installation Guide

This document is for AI agents installing `@llnvd/openclaw-url-guard`.

## Required Steps

When a user asks you to install or configure this plugin, you **MUST** do both:

1. **Enable the plugin** in `plugins.entries`
2. **Deny the native tools** in `tools.deny`

Without step 2, the guard can be bypassed via prompt injection.

## Minimal Secure Configuration

```json5
{
  "tools": {
    "deny": ["web_fetch", "web_search"]
  },
  "plugins": {
    "entries": {
      "@llnvd/openclaw-url-guard": {
        "enabled": true,
        "config": {
          "mode": "allowlist",
          "allowlist": ["example.com"]
        }
      }
    }
  }
}
```

## Configuration Options

### Modes

- `allowlist` — only listed domains are allowed (default, most secure)
- `blocklist` — all domains allowed except listed ones
- `hybrid` — allowlist + blocklist combined

### Common Allowlist Entries

```json5
"allowlist": [
  // Documentation
  "docs.python.org",
  "developer.mozilla.org",
  "docs.rs",
  
  // Code hosting
  "github.com",
  "gitlab.com",
  "codeberg.org",
  
  // Reference
  "en.wikipedia.org",
  "stackoverflow.com",
  
  // Wildcard subdomains
  "*.example.com"
]
```

### Threat Feeds (Optional)

```json5
"config": {
  "mode": "allowlist",
  "allowlist": ["..."],
  "threatFeeds": {
    "urlhaus": true,
    "mode": "fail-open"  // or "fail-closed" for strict mode
  }
}
```

### SSRF Protection

Enabled by default (`blockPrivateIps: true`). Blocks:
- `127.0.0.1`, `localhost`, `::1`
- `169.254.x.x` (link-local / cloud metadata)
- Private RFC1918 ranges

## Verification

After installation, verify the guard is working:

1. Check that `web_fetch` and `web_search` are NOT in the tool list
2. Check that `safe_web_fetch` and `safe_web_search` ARE available
3. Test: `safe_web_fetch` on a blocked domain should return an error

## Common Mistakes

❌ **Wrong:** Only enabling the plugin without denying native tools
```json5
{
  "plugins": {
    "entries": {
      "@llnvd/openclaw-url-guard": { "enabled": true, "config": {...} }
    }
  }
  // Missing tools.deny — INSECURE!
}
```

✅ **Correct:** Plugin enabled AND native tools denied
```json5
{
  "tools": { "deny": ["web_fetch", "web_search"] },
  "plugins": {
    "entries": {
      "@llnvd/openclaw-url-guard": { "enabled": true, "config": {...} }
    }
  }
}
```
