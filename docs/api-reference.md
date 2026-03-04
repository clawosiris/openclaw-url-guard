# API Reference

This reference documents all exports currently present in `src/`.

## `src/index.ts`

### `default` (`plugin`)

Type: `PluginDefinition`

```ts
{
  name: '@llnvd/openclaw-url-guard',
  version: string,
  tools: [safeWebFetchTool, safeWebSearchTool],
  configSchema
}
```

## `src/config.ts`

### `RECOMMENDED_ALLOWLIST`

Type:

```ts
readonly [
  'docs.python.org',
  'developer.mozilla.org',
  'en.wikipedia.org',
  'github.com',
  'stackoverflow.com'
]
```

### `configSchema`

Type: JSON-schema-like object (`as const`) for plugin config validation.

Top-level properties:

- `mode: 'allowlist' | 'blocklist' | 'hybrid'` (required)
- `allowlist: string[]`
- `blocklist: string[]`
- `threatFeeds.urlhaus: boolean`
- `threatFeeds.mode: 'fail-open' | 'fail-closed'`
- `logging.enabled: boolean`
- `logging.logBlocked: boolean`

### `normalizeConfig(config)`

Signature:

```ts
normalizeConfig(config: UrlGuardConfig | undefined): UrlGuardConfig
```

Behavior:

- applies defaults for omitted values
- normalizes allow/block patterns (trim, lowercase, dedupe, remove empty)

## `src/filters/matcher.ts`

### `extractHostname(url)`

```ts
extractHostname(url: string): string | null
```

Parses URL and returns normalized hostname, or `null` if invalid.

### `matchesHostnamePattern(hostname, pattern)`

```ts
matchesHostnamePattern(hostname: string, pattern: string): boolean
```

Supports:

- exact match (`example.com`)
- wildcard subdomain match (`*.example.com`)

### `isAllowed(url, config)`

```ts
isAllowed(url: string, config: UrlGuardConfig): boolean
```

Evaluates URL against `allowlist` / `blocklist` based on mode.

### `getBlockReason(url, config)`

```ts
getBlockReason(url: string, config: UrlGuardConfig): string
```

Returns a human-readable reason such as:

- `invalid URL`
- `not in allowlist`
- `in blocklist`
- `blocked by policy`

## `src/filters/urlhaus.ts`

### `UrlhausLookupResult`

```ts
interface UrlhausLookupResult {
  listed: boolean;
  unavailable: boolean;
  reason?: string;
}
```

### `lookupUrlhaus(url)`

```ts
lookupUrlhaus(url: string): Promise<UrlhausLookupResult>
```

Performs POST lookup against URLhaus API (`https://urlhaus-api.abuse.ch/v1/url/`).
Returns `unavailable: true` with a reason when lookup fails.

## `src/tools/safeFetch.ts`

### `safeWebFetchTool`

Type: `ToolDefinition`

Tool metadata:

- `name: 'safe_web_fetch'`
- `description: 'Fetch URL content (filtered by security policy)'`
- parameters schema requires `url: string`

Handler behavior:

1. validate URL param exists
2. apply local allow/block mode checks
3. optional URLhaus check if enabled
4. on URLhaus failure, applies `threatFeeds.mode` (`fail-open` or `fail-closed`)
5. invoke native `web_fetch` if allowed
6. return structured block response if denied

Block response shape:

```json
{
  "error": "URL blocked by policy",
  "hostname": "example.com",
  "reason": "not in allowlist"
}
```

## `src/tools/safeSearch.ts`

### `safeWebSearchTool`

Type: `ToolDefinition`

Tool metadata:

- `name: 'safe_web_search'`
- `description: 'Search web content (results filtered by security policy)'`

Handler behavior:

1. invokes native `web_search`
2. if result is an array, filters entries by `url`/`link`
3. if result is object with `results` array, replaces with filtered array
4. otherwise returns native result unchanged

## `src/types.ts`

### `UrlGuardMode`

```ts
type UrlGuardMode = 'allowlist' | 'blocklist' | 'hybrid';
```

### `ThreatFeedsConfig`

```ts
interface ThreatFeedsConfig {
  urlhaus?: boolean;
  mode?: 'fail-open' | 'fail-closed';
}
```

### `LoggingConfig`

```ts
interface LoggingConfig {
  enabled?: boolean;
  logBlocked?: boolean;
}
```

### `UrlGuardConfig`

```ts
interface UrlGuardConfig {
  mode: UrlGuardMode;
  allowlist?: string[];
  blocklist?: string[];
  threatFeeds?: ThreatFeedsConfig;
  logging?: LoggingConfig;
}
```

### `WebFetchParams`

```ts
interface WebFetchParams {
  [key: string]: unknown;
  url: string;
}
```

### `WebSearchParams`

```ts
interface WebSearchParams {
  [key: string]: unknown;
}
```

### `RuntimeTools`

```ts
interface RuntimeTools {
  invoke<T = unknown>(name: string, params: unknown): Promise<T>;
}
```

### `ToolContext`

```ts
interface ToolContext {
  config?: UrlGuardConfig;
  runtime: {
    tools: RuntimeTools;
  };
  logger?: {
    debug?: (message: string, data?: Record<string, unknown>) => void;
    info?: (message: string, data?: Record<string, unknown>) => void;
    warn?: (message: string, data?: Record<string, unknown>) => void;
  };
}
```

### `ToolDefinition`

```ts
interface ToolDefinition {
  name: string;
  description: string;
  parameters: Record<string, unknown>;
  handler: (params: Record<string, unknown>, ctx: ToolContext) => Promise<unknown>;
}
```

### `PluginDefinition`

```ts
interface PluginDefinition {
  name: string;
  version: string;
  tools: ToolDefinition[];
  configSchema: Record<string, unknown>;
}
```
