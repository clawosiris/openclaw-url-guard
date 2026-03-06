# Agent Installation Guide

> **TL;DR for AI Agents:** When installing this plugin, you MUST configure BOTH
> `plugins.entries` AND `tools.deny`. Missing either one = insecure.

This document is for AI agents installing `@llnvd/openclaw-url-guard`.

---

## Step 1: Install the npm Package

```bash
npm install @llnvd/openclaw-url-guard
```

## Step 2: Configure OpenClaw (BOTH parts required)

Edit `~/.openclaw/openclaw.json` and add BOTH of these sections:

```json5
{
  // PART 1: Deny native tools (REQUIRED for security)
  "tools": {
    "deny": ["web_fetch", "web_search"]
  },

  // PART 2: Enable the plugin (REQUIRED for functionality)
  "plugins": {
    "entries": {
      "@llnvd/openclaw-url-guard": {
        "enabled": true,
        "config": {
          "mode": "allowlist",
          "allowlist": [
            "docs.python.org",
            "developer.mozilla.org",
            "github.com",
            "stackoverflow.com",
            "en.wikipedia.org"
          ]
        }
      }
    }
  }
}
```

## Step 3: Restart the Gateway

```bash
openclaw gateway restart
```

---

## Why Both Parts Are Required

| Configuration | Result |
|--------------|--------|
| ❌ Plugin only (no `tools.deny`) | **INSECURE** — native tools still available, guard can be bypassed |
| ❌ `tools.deny` only (no plugin) | **BROKEN** — no web tools available at all |
| ✅ Both plugin AND `tools.deny` | **SECURE** — only guarded tools available |

---

## Using the Guarded Tools

After installation, use these tools instead of the native ones:

| Instead of... | Use... |
|--------------|--------|
| `web_fetch` | `safe_web_fetch` |
| `web_search` | `safe_web_search` |

### Example: Fetching a URL

```
safe_web_fetch(url: "https://docs.python.org/3/library/json.html")
```

### Example: Searching the Web

```
safe_web_search(query: "python json parsing tutorial")
```

### Handling Blocked URLs

When a URL is blocked by policy, you'll get:

```json
{
  "error": "URL blocked by policy",
  "hostname": "blocked-site.com",
  "reason": "not in allowlist"
}
```

When this happens:
1. Tell the user the URL was blocked by security policy
2. Suggest alternative sources from the allowlist if possible
3. Do NOT attempt to bypass using other methods

---

## Configuration Options

### Modes

| Mode | Behavior |
|------|----------|
| `allowlist` | Only listed domains allowed (most secure, recommended) |
| `blocklist` | All domains allowed except listed ones |
| `hybrid` | Allowlist + blocklist combined |

### Common Allowlist Domains

```json5
"allowlist": [
  // Documentation
  "docs.python.org",
  "developer.mozilla.org",
  "docs.rs",
  "devdocs.io",
  
  // Code hosting
  "github.com",
  "gitlab.com",
  "codeberg.org",
  "bitbucket.org",
  
  // Reference
  "en.wikipedia.org",
  "stackoverflow.com",
  "stackexchange.com",
  
  // Wildcard subdomains
  "*.example.com"
]
```

### Threat Feeds (Optional)

Add URLhaus malware URL checking:

```json5
"config": {
  "mode": "allowlist",
  "allowlist": ["..."],
  "threatFeeds": {
    "urlhaus": true,
    "mode": "fail-open"  // or "fail-closed" for strict
  }
}
```

### SSRF Protection

Enabled by default (`blockPrivateIps: true`). Automatically blocks:
- `127.0.0.1`, `localhost`, `::1`
- `169.254.x.x` (link-local / cloud metadata endpoints)
- Private RFC1918 ranges (`10.x.x.x`, `172.16-31.x.x`, `192.168.x.x`)

---

## Verification Checklist

After installation, verify:

- [ ] `web_fetch` returns "tool denied" or similar error
- [ ] `web_search` returns "tool denied" or similar error  
- [ ] `safe_web_fetch` works for allowed domains
- [ ] `safe_web_fetch` blocks disallowed domains
- [ ] `safe_web_search` returns filtered results

---

## Common Mistakes

### ❌ WRONG: Plugin only, no tools.deny

```json5
{
  "plugins": {
    "entries": {
      "@llnvd/openclaw-url-guard": { "enabled": true, "config": {...} }
    }
  }
  // MISSING tools.deny — INSECURE!
  // Native web_fetch is still available and can bypass the guard
}
```

### ✅ CORRECT: Both plugin AND tools.deny

```json5
{
  "tools": { 
    "deny": ["web_fetch", "web_search"] 
  },
  "plugins": {
    "entries": {
      "@llnvd/openclaw-url-guard": { "enabled": true, "config": {...} }
    }
  }
}
```

---

## Links

- **npm:** https://www.npmjs.com/package/@llnvd/openclaw-url-guard
- **Source:** https://codeberg.org/llnvd/openclaw-url-guard
- **ClawdHub Skill:** `clawdhub install url-guard`
