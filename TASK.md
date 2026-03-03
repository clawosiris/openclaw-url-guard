# Implementation Task: OpenClaw URL Guard Plugin

## Overview
Implement an OpenClaw plugin that provides URL filtering for `web_fetch` and `web_search` tools.

## Spec Reference
See Issue #1: https://codeberg.org/llnvd/openclaw-url-guard/issues/1

## Directory Structure
```
src/
├── index.ts              # Plugin entry point
├── tools/
│   ├── safeFetch.ts      # safe_web_fetch tool
│   └── safeSearch.ts     # safe_web_search tool
├── filters/
│   ├── matcher.ts        # Hostname matching with wildcards
│   └── urlhaus.ts        # URLhaus threat feed client (optional)
├── config.ts             # Config schema + validation
└── types.ts              # TypeScript types
package.json
tsconfig.json
README.md
```

## Requirements

### 1. Plugin Entry (src/index.ts)
- Export default plugin object with:
  - `name`: "@llnvd/openclaw-url-guard"
  - `version`: from package.json
  - `tools`: array of tool definitions
  - `configSchema`: JSON schema for plugin config

### 2. Config Schema (src/config.ts)
```typescript
interface UrlGuardConfig {
  mode: 'allowlist' | 'blocklist' | 'hybrid';
  allowlist?: string[];      // Hostnames, supports wildcards (*.example.com)
  blocklist?: string[];      // Hostnames to block
  threatFeeds?: {
    urlhaus?: boolean;       // Enable URLhaus feed
  };
  logging?: {
    enabled?: boolean;
    logBlocked?: boolean;
  };
}
```

### 3. Hostname Matcher (src/filters/matcher.ts)
- `isAllowed(url: string, config: UrlGuardConfig): boolean`
- Support wildcards: `*.example.com` matches `foo.example.com`
- Support exact matches: `example.com`
- Handle edge cases: ports, paths, query strings (only match hostname)

### 4. safe_web_fetch Tool (src/tools/safeFetch.ts)
- Same parameters as native `web_fetch`
- Before fetching:
  1. Parse URL and extract hostname
  2. Check against allowlist/blocklist using matcher
  3. If blocked, return error with reason
  4. If allowed, invoke native `web_fetch` via `ctx.runtime.tools.invoke()`

### 5. safe_web_search Tool (src/tools/safeSearch.ts)  
- Same parameters as native `web_search`
- After searching:
  1. Filter results to only include allowed hostnames
  2. Log any filtered results if logging enabled
  3. Return filtered results

### 6. Default Allowlist
Include a sensible default allowlist in the README as an example:
- docs.python.org
- developer.mozilla.org
- en.wikipedia.org
- github.com
- stackoverflow.com

## Implementation Notes

### Tool Registration Pattern
```typescript
export default {
  name: "@llnvd/openclaw-url-guard",
  tools: [{
    name: "safe_web_fetch",
    description: "Fetch URL content (filtered by security policy)",
    parameters: { /* same as web_fetch */ },
    handler: async (params, ctx) => {
      // implementation
    }
  }]
}
```

### Invoking Native Tools
```typescript
// Inside handler:
const result = await ctx.runtime.tools.invoke("web_fetch", params);
return result;
```

### Error Response Format
```typescript
return {
  error: "URL blocked by policy",
  hostname: "blocked-site.com",
  reason: "not in allowlist"
};
```

## Testing
- Add basic unit tests for the matcher
- Test wildcard matching
- Test allowlist/blocklist/hybrid modes

## Commit Guidelines
- Commit after each major component is complete
- Use conventional commits: `feat:`, `fix:`, `docs:`, `test:`
- Push to origin when done

## Priority
1. Config schema + types
2. Hostname matcher
3. safe_web_fetch tool
4. safe_web_search tool
5. Tests
6. Documentation
