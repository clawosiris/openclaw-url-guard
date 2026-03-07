# Agent Installation Guide

This guide is for AI agents installing the URL Guard plugin.

## Quick Install

```bash
npm install @llnvd/openclaw-url-guard
```

## Configure

Add to `~/.openclaw/openclaw.json`:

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
            "github.com",
            "stackoverflow.com"
          ]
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

## How It Works

The plugin intercepts `web_fetch` and `web_search` calls via hooks:

- URLs in the allowlist → **allowed**
- URLs not in allowlist → **blocked** with error message

You use `web_fetch` and `web_search` normally — the guard is transparent.

## Blocked Response

When a URL is blocked, the tool call fails with:

```
URL blocked: not in allowlist
```

Handle this gracefully — inform the user the URL isn't accessible.

## Common Patterns

### Documentation sites only

```json
{
  "mode": "allowlist",
  "allowlist": [
    "docs.python.org",
    "developer.mozilla.org",
    "docs.rs",
    "devdocs.io"
  ]
}
```

### Block known bad, allow rest

```json
{
  "mode": "blocklist",
  "blocklist": ["evil.com", "*.malware.org"]
}
```

### With threat feed

```json
{
  "mode": "blocklist",
  "blocklist": [],
  "threatFeeds": {
    "urlhaus": true,
    "mode": "fail-open"
  }
}
```
