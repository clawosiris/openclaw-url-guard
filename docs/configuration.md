# Configuration

`@llnvd/openclaw-url-guard` is configured under your OpenClaw plugin entry.

## Full Config Shape

```ts
interface UrlGuardConfig {
  mode: 'allowlist' | 'blocklist' | 'hybrid';
  allowlist?: string[];
  blocklist?: string[];
  threatFeeds?: {
    urlhaus?: boolean;
    mode?: 'fail-open' | 'fail-closed';
  };
  logging?: {
    enabled?: boolean;
    logBlocked?: boolean;
  };
}
```

## Defaults

When values are omitted, `normalizeConfig()` applies these defaults:

```yaml
mode: allowlist
allowlist: []
blocklist: []
threatFeeds:
  urlhaus: false
  mode: fail-open
logging:
  enabled: false
  logBlocked: true
```

Important default behavior:

- default `mode: allowlist` with an empty `allowlist` blocks all URLs until you add allowed domains.
- `logBlocked` only has effect when `logging.enabled: true`.

## Normalization Rules

`allowlist` and `blocklist` are normalized by:

- trimming whitespace
- lowercasing
- dropping empty strings
- deduplicating entries

Hostname matching also normalizes trailing dots (`example.com.` -> `example.com`).

## Pattern Syntax

Supported today:

- `example.com`: exact hostname only
- `*.example.com`: any subdomain of `example.com`, but not apex `example.com`

Not supported today:

- regex patterns
- `**.example.com` apex+subdomain shorthand

## JSON Schema (`configSchema`)

The plugin exports a JSON schema with:

- top-level `type: object`
- `required: ["mode"]`
- `additionalProperties: false` at top-level and nested objects

Allowed top-level keys:

- `mode`
- `allowlist`
- `blocklist`
- `threatFeeds.urlhaus`
- `threatFeeds.mode`
- `logging.enabled`
- `logging.logBlocked`

## Example: Strict Allowlist

```yaml
plugins:
  - name: "@llnvd/openclaw-url-guard"
    config:
      mode: allowlist
      allowlist:
        - docs.python.org
        - developer.mozilla.org
        - "*.wikipedia.org"
```

## Example: Broad Blocklist

```yaml
plugins:
  - name: "@llnvd/openclaw-url-guard"
    config:
      mode: blocklist
      blocklist:
        - bad.example.com
        - "*.malware.test"
      logging:
        enabled: true
        logBlocked: true
```

## Example: Hybrid + URLhaus

```yaml
plugins:
  - name: "@llnvd/openclaw-url-guard"
    config:
      mode: hybrid
      allowlist:
        - github.com
        - "*.github.com"
      blocklist:
        - gist.github.com
      threatFeeds:
        urlhaus: true
        mode: fail-closed
      logging:
        enabled: true
        logBlocked: true
```

`threatFeeds.mode` controls URLhaus failure behavior:

- `fail-open` (default): allow fetch when URLhaus lookup fails.
- `fail-closed`: block fetch when URLhaus lookup fails.
