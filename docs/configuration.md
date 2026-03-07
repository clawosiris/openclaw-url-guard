# Configuration

`@llnvd/openclaw-url-guard` is configured under your OpenClaw plugin entry.

## Full Config Shape

```ts
interface UrlGuardConfig {
  mode: 'allowlist' | 'blocklist' | 'hybrid';
  allowlist?: string[];
  blocklist?: string[];
  blockPrivateIps?: boolean;
  ssrf?: {
    validateDns?: boolean;
    dnsTimeoutMs?: number;
    validateRedirects?: boolean;
    maxRedirects?: number;
    allowProtocolDowngrade?: boolean;
  };
  threatFeeds?: {
    urlhaus?: boolean;
    mode?: 'fail-open' | 'fail-closed';
  };
  scoring?: {
    enabled?: boolean;
    defaultScore?: number; // -10..10
    minScore?: number; // -10..10
    rules?: Array<{
      domain: string;
      score: number; // -10..10
      reason?: string;
    }>;
    feedScores?: {
      urlhaus?: {
        online?: number;
        offline?: number;
      };
      spamhaus?: {
        botnet_cc?: number;
        phishing_domain?: number;
        spammer_domain?: number;
        abused_redirector?: number;
        'abused_legit_*'?: number;
      };
    };
  };
  logging?: {
    enabled?: boolean;
    logBlocked?: boolean;
    verboseErrors?: boolean;
  };
}
```

## Defaults

When values are omitted, `normalizeConfig()` applies these defaults:

```yaml
mode: allowlist
allowlist: []
blocklist: []
blockPrivateIps: true
ssrf:
  validateDns: true
  dnsTimeoutMs: 5000
  validateRedirects: true
  maxRedirects: 10
  allowProtocolDowngrade: false
threatFeeds:
  urlhaus: false
  mode: fail-open
scoring:
  enabled: false
  defaultScore: 0
  minScore: -6
  rules: []
  feedScores:
    urlhaus:
      online: -10
      offline: -7
    spamhaus:
      botnet_cc: -10
      phishing_domain: -10
      spammer_domain: -8
      abused_legit_*: -6
      abused_redirector: -4
logging:
  enabled: false
  logBlocked: true
  verboseErrors: false
```

Important default behavior:

- default `mode: allowlist` with an empty `allowlist` blocks all URLs until you add allowed domains.
- `blockPrivateIps: true` blocks localhost/`.local` hostnames, RFC1918/private ranges, link-local addresses, and cloud metadata IP targets by default.
- SSRF protections are enabled by default: DNS resolution validation, redirect-hop validation, and HTTPS->HTTP downgrade blocking.
- `logBlocked` only has effect when `logging.enabled: true`.
- `logging.verboseErrors: false` keeps tool error responses minimal (`error` + `hostname` only).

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
- `blockPrivateIps`
- `ssrf.validateDns`
- `ssrf.dnsTimeoutMs`
- `ssrf.validateRedirects`
- `ssrf.maxRedirects`
- `ssrf.allowProtocolDowngrade`
- `threatFeeds.urlhaus`
- `threatFeeds.mode`
- `scoring.enabled`
- `scoring.defaultScore`
- `scoring.minScore`
- `scoring.rules[].domain`
- `scoring.rules[].score`
- `scoring.rules[].reason`
- `scoring.feedScores.urlhaus.online`
- `scoring.feedScores.urlhaus.offline`
- `scoring.feedScores.spamhaus.botnet_cc`
- `scoring.feedScores.spamhaus.phishing_domain`
- `scoring.feedScores.spamhaus.spammer_domain`
- `scoring.feedScores.spamhaus.abused_legit_*`
- `scoring.feedScores.spamhaus.abused_redirector`
- `logging.enabled`
- `logging.logBlocked`
- `logging.verboseErrors`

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

## SSRF Hardening Controls

SSRF protections are enabled by default and should only be relaxed if you fully trust your runtime network boundary.

- `ssrf.validateDns`: resolves hostnames before fetch and blocks requests if any resolved address is private/reserved.
- `ssrf.dnsTimeoutMs`: DNS timeout (fail-closed on resolution errors/timeouts).
- `ssrf.validateRedirects`: validates each redirect hop manually against URL policy + DNS checks.
- `ssrf.maxRedirects`: caps redirect depth.
- `ssrf.allowProtocolDowngrade`: when `false` (default), blocks HTTPS->HTTP redirects.

Example (not recommended for production):

```yaml
plugins:
  - name: "@llnvd/openclaw-url-guard"
    config:
      mode: blocklist
      blocklist: []
      ssrf:
        validateDns: false
        validateRedirects: false
        allowProtocolDowngrade: true
```

## Example: Trust Scoring

```yaml
plugins:
  - name: "@llnvd/openclaw-url-guard"
    config:
      mode: allowlist
      threatFeeds:
        urlhaus: true
        mode: fail-open
      scoring:
        enabled: true
        defaultScore: 0
        minScore: -6
        rules:
          - domain: github.com
            score: 8
            reason: trusted code host
          - domain: "*.new-domain.example"
            score: -4
            reason: newly observed domain
```
