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
- `private or internal IP blocked`

### `isPrivateIp(hostname)`

```ts
isPrivateIp(hostname: string): boolean
```

Returns `true` if the hostname matches private/reserved IP patterns or private hostnames.

### `isPrivateHostname(hostname)`

```ts
isPrivateHostname(hostname: string): boolean
```

Returns `true` if the hostname matches:
- `localhost` (exact, case-insensitive)
- `*.localhost`
- `localhost.localdomain`
- `*.local`

## `src/filters/dns.ts`

### `DnsValidationResult`

```ts
interface DnsValidationResult {
  allowed: boolean;
  addresses?: string[];
  blockedAddress?: string;
  error?: string;
}
```

### `validateDnsResolution(hostname, timeoutMs?)`

```ts
validateDnsResolution(hostname: string, timeoutMs?: number): Promise<DnsValidationResult>
```

Resolves the hostname and validates all resolved IPs against private/reserved ranges.

- Returns `allowed: true` if all resolved IPs are public
- Returns `allowed: false` with `blockedAddress` if any IP is private
- Returns `allowed: false` with `error` on DNS failure (fail-closed)
- Default timeout: 5000ms

## `src/filters/redirect.ts`

### `RedirectResult`

```ts
interface RedirectResult {
  allowed: boolean;
  finalUrl?: string;
  response?: Response;
  blockReason?: string;
  redirectChain?: string[];
}
```

### `fetchWithRedirectValidation(url, config, options?, maxRedirects?)`

```ts
fetchWithRedirectValidation(
  url: string,
  config: UrlGuardConfig,
  options?: RequestInit,
  maxRedirects?: number
): Promise<RedirectResult>
```

Fetches URL with manual redirect handling, validating each hop:

1. Checks hostname against policy (`isAllowed`)
2. Checks for private hostnames (`isPrivateHostname`)
3. Validates DNS resolution (`validateDnsResolution`)
4. Blocks protocol downgrades (HTTPS → HTTP) unless `ssrf.allowProtocolDowngrade: true`
5. Follows redirects up to `maxRedirects` (default: 10)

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

1. Validate URL param exists and extract hostname
2. Check private IP/hostname blocking (`blockPrivateIps`)
3. **Enforce policy** — `isAllowed()` against allowlist/blocklist
4. If scoring enabled, apply score-based decision
5. If SSRF DNS validation enabled, validate resolved IPs
6. If SSRF redirect validation enabled, validate each redirect hop
7. Optional URLhaus check if enabled
8. On URLhaus failure, applies `threatFeeds.mode` (`fail-open` or `fail-closed`)
9. Invoke native `web_fetch` if all checks pass
10. Return structured block response if denied

Block response shape:

```json
{
  "error": "URL blocked by policy",
  "hostname": "example.com",
  "reason": "not in allowlist"
}
```

Additional fields when scoring enabled:

```json
{
  "error": "URL blocked by policy",
  "hostname": "example.com",
  "reason": "score below threshold",
  "score": -8,
  "scoreSources": [...]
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

### `SsrfConfig`

```ts
interface SsrfConfig {
  validateDns?: boolean;
  dnsTimeoutMs?: number;
  validateRedirects?: boolean;
  maxRedirects?: number;
  allowProtocolDowngrade?: boolean;
}
```

### `ScoringConfig`

```ts
interface ScoringConfig {
  enabled?: boolean;
  defaultScore?: number;
  minScore?: number;
  rules?: ScoringRule[];
  feedScores?: ScoringFeedScores;
}
```

### `ScoreResult`

```ts
interface ScoreResult {
  finalScore: number;
  sources: ScoreSource[];
  allowed: boolean;
}
```

### `UrlGuardConfig`

```ts
interface UrlGuardConfig {
  mode: UrlGuardMode;
  allowlist?: string[];
  blocklist?: string[];
  blockPrivateIps?: boolean;
  ssrf?: SsrfConfig;
  threatFeeds?: ThreatFeedsConfig;
  scoring?: ScoringConfig;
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
