# openclaw-url-guard

OpenClaw plugin for URL allowlisting/blocklisting for `web_fetch` and `web_search`.

## Features

- `safe_web_fetch`: validates URL hostnames before calling native `web_fetch`
- `safe_web_search`: filters native `web_search` results by hostname policy
- Allowlist, blocklist, and hybrid modes
- Wildcard hostname matching (`*.example.com`)
- Optional URLhaus threat feed check

## Installation

```bash
npm install
npm run build
```

## Plugin Export

The plugin entry point is [`src/index.ts`](src/index.ts) and exports:

- `name`: `@llnvd/openclaw-url-guard`
- `version`: from `package.json`
- `tools`: `safe_web_fetch`, `safe_web_search`
- `configSchema`: JSON schema for plugin configuration

## Configuration

```ts
interface UrlGuardConfig {
  mode: 'allowlist' | 'blocklist' | 'hybrid';
  allowlist?: string[];
  blocklist?: string[];
  threatFeeds?: {
    urlhaus?: boolean;
  };
  logging?: {
    enabled?: boolean;
    logBlocked?: boolean;
  };
}
```

## Example (Recommended Default Allowlist)

```json
{
  "mode": "allowlist",
  "allowlist": [
    "docs.python.org",
    "developer.mozilla.org",
    "en.wikipedia.org",
    "github.com",
    "stackoverflow.com"
  ],
  "logging": {
    "enabled": true,
    "logBlocked": true
  }
}
```

## Development

```bash
npm test
npm run build
```
