# openclaw-url-guard

OpenClaw plugin for URL allowlisting and blocklisting. Protects agents from accessing malicious or unauthorized websites by wrapping `web_fetch` and `web_search` tools with policy enforcement.

## Why?

Playwright (which powers OpenClaw's browser tools) has **no built-in malware or phishing protection**. Safe Browsing features are disabled in automation browsers. This plugin adds the missing security layer.

## Features

- **`safe_web_fetch`** — Validates URLs before fetching
- **`safe_web_search`** — Filters search results by hostname policy
- **Allowlist mode** — Only permit known-good domains
- **Blocklist mode** — Block known-bad domains, allow others
- **Hybrid mode** — Combine both for defense in depth
- **Wildcard matching** — `*.example.com` matches all subdomains
- **Regex patterns** — `regex:.*\.gov$` for complex rules
- **URLhaus integration** — Block known malware distribution URLs (coming soon)

## Installation

```bash
npm install @llnvd/openclaw-url-guard
```

## Configuration

Add to your OpenClaw config (`~/.openclaw/config.yaml`):

```yaml
plugins:
  - name: "@llnvd/openclaw-url-guard"
    config:
      mode: allowlist  # or "blocklist" or "hybrid"
      
      # Allowlist: only these domains are permitted
      allowlist:
        - docs.python.org
        - developer.mozilla.org
        - "*.wikipedia.org"
        - github.com
        - stackoverflow.com
        
      # Blocklist: these domains are always blocked
      blocklist:
        - "*.malware.com"
        - "regex:.*\\.tk$"  # Suspicious TLD
        
      # Optional: URLhaus threat feed
      threatFeeds:
        urlhaus:
          enabled: true
          updateInterval: 3600  # seconds
```

### Mode Options

| Mode | Behavior |
|------|----------|
| `allowlist` | Block everything except explicitly allowed domains |
| `blocklist` | Allow everything except explicitly blocked domains |
| `hybrid` | Check blocklist first, then require allowlist match |

### Pattern Syntax

| Pattern | Matches |
|---------|---------|
| `example.com` | Exact domain only |
| `*.example.com` | All subdomains (not apex) |
| `**.example.com` | Apex and all subdomains |
| `regex:.*\.gov$` | Any .gov domain |

## How It Works

The plugin uses the **wrapper tool pattern**:

1. Disables native `web_fetch` and `web_search` tools
2. Provides `safe_web_fetch` and `safe_web_search` replacements
3. Validates URLs against configured policies
4. Calls the native tool only if the URL passes validation
5. Returns clear error messages for blocked URLs

```
Agent Request → safe_web_fetch → Policy Check → native web_fetch → Response
                                      ↓
                              (blocked) → Error: "URL blocked by policy"
```

## Recommended Allowlist

For development/research agents:

```yaml
allowlist:
  # Documentation
  - docs.python.org
  - developer.mozilla.org
  - devdocs.io
  - "*.readthedocs.io"
  
  # Code & Reference
  - github.com
  - stackoverflow.com
  - "*.stackexchange.com"
  
  # Knowledge
  - "*.wikipedia.org"
  - arxiv.org
```

## Security Considerations

- **Default deny** — Use allowlist mode for untrusted agents
- **Threat feeds** — Enable URLhaus to catch known malware URLs
- **Audit logs** — All blocked requests are logged with reasons
- **No bypass** — Agents cannot disable or reconfigure the plugin

## API

### `safe_web_fetch`

```typescript
safe_web_fetch(url: string, options?: FetchOptions): Promise<FetchResult>
```

Validates URL hostname against policy before fetching.

### `safe_web_search`

```typescript
safe_web_search(query: string, options?: SearchOptions): Promise<SearchResult>
```

Performs search, then filters results to only include allowed domains.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and guidelines.

## License

MIT
