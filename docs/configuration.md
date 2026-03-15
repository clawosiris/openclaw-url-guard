# Configuration

`openclaw-url-guard` is configured under your OpenClaw plugin entry.

## Installation

```bash
openclaw plugins install @llnvd/openclaw-url-guard
openclaw gateway restart
```

## Full Config Shape

```ts
// Allowlist/blocklist can be:
// - Single preset: "preset:developer"
// - Array of domains: ["github.com", "docs.python.org"]
// - Mixed: ["preset:developer", "custom.com"]
type ListConfig = string | string[];

interface UrlGuardConfig {
  mode?: 'allowlist' | 'blocklist' | 'hybrid';  // defaults to 'allowlist'
  allowlist?: ListConfig;
  blocklist?: ListConfig;
  blockPrivateIps?: boolean;
  workspaces?: Record<string, WorkspacePolicyOverride>;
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

## Example: Using Presets (Recommended)

```yaml
plugins:
  entries:
    openclaw-url-guard:
      enabled: true
      config:
        mode: allowlist
        allowlist: "preset:developer"
```

Available presets:

| Preset | Description |
|--------|-------------|
| `preset:minimal` | Original 5-domain list |
| `preset:docs` | Documentation sites (25+ domains) |
| `preset:code` | Code hosting platforms |
| `preset:packages` | Package registries |
| `preset:reference` | Reference sites |
| `preset:cloud` | Cloud provider docs |
| `preset:ai` | AI/ML sites |
| `preset:developer` | Union of docs + code + packages + reference |
| `preset:enterprise` | Developer + cloud |
| `preset:threats` | Blocklist for known threats |

## Example: Preset + Custom Domains

```yaml
plugins:
  entries:
    openclaw-url-guard:
      enabled: true
      config:
        mode: allowlist
        allowlist:
          - "preset:developer"
          - "internal.company.com"
          - "*.myorg.dev"
```

## Example: Strict Allowlist (Manual)

```yaml
plugins:
  entries:
    openclaw-url-guard:
      enabled: true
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

## Per-Workspace Policies

Different workspaces (projects) can have different URL policies. Workspace policies use **restrictive merge** semantics — they can only tighten, never loosen, the global policy.

### Workspace Policy Shape

```ts
interface WorkspacePolicyOverride {
  allowlist?: string[];  // Intersects with global (restricts)
  blocklist?: string[];  // Unions with global (extends)
}
```

**Key behaviors:**

- **Mode is inherited** — Workspaces always use the global `mode`. You cannot change a workspace from `allowlist` to `blocklist`.
- **Allowlist intersection** — Workspace allowlist restricts the global allowlist (only domains in BOTH are allowed).
- **Blocklist union** — Workspace blocklist extends the global blocklist (domains in EITHER are blocked).
- **Exact path matching** — Policies apply to the exact configured workspace path only, not subdirectories.

### Path Matching Behavior

Workspace policies use **exact path matching**:

| Configured Path | Agent workspacePath | Policy Applied |
|-----------------|---------------------|----------------|
| `/projects/secure` | `/projects/secure` | ✅ Workspace policy |
| `/projects/secure` | `/projects/secure/subdir` | ❌ Global policy (no match) |
| `/projects/secure` | `/projects/other` | ❌ Global policy (no match) |

This is a security-first design: subdirectories do not automatically inherit parent workspace policies. If you need to cover subdirectories, configure each path explicitly or structure your workspaces accordingly.

### Path Normalization

Workspace paths are normalized before matching:

- Symlinks are resolved via `realpathSync()`
- Trailing slashes are removed
- Relative paths are rejected (must be absolute)

If two configured paths normalize to the same realpath (e.g., a symlink and its target), config validation throws an error.

### Example: Per-Workspace Policies

```yaml
plugins:
  - name: "@llnvd/openclaw-url-guard"
    config:
      # Global policy (security floor)
      mode: allowlist
      allowlist:
        - github.com
        - docs.python.org
        - developer.mozilla.org
      blocklist:
        - malware.com
      
      # Per-workspace overrides
      workspaces:
        # Fintech project: strict allowlist
        /home/user/fintech-project:
          allowlist:
            - api.stripe.com
            - docs.stripe.com
          # Result: only api.stripe.com and docs.stripe.com allowed
          # (intersection with global removes github.com, docs.python.org, etc.)
        
        # Research project: add competitor to blocklist
        /home/user/research:
          blocklist:
            - competitor.com
          # Result: blocklist is [malware.com, competitor.com]
          # (union extends global blocklist)
```

### Warnings and Diagnostics

The plugin logs warnings for:

- **Non-existent workspace paths** — Policy is still configured, but warns at startup
- **Empty allowlist intersection** — When workspace allowlist has no overlap with global, all URLs are blocked
- **Relative runtime paths** — If `workspacePath` from hook context is relative, falls back to global policy with warning

### Security Considerations

Workspace policies are designed to be **restrictive-only**:

- ✅ Workspace can ADD domains to blocklist (more blocking)
- ✅ Workspace can REMOVE domains from allowlist (less access)
- ❌ Workspace CANNOT add domains to allowlist (no expansion)
- ❌ Workspace CANNOT remove domains from blocklist (no unblocking)
- ❌ Workspace CANNOT change mode (no policy relaxation)

This prevents:
- Malicious repos with permissive `.url-guard.yaml` files (not supported)
- Agents manipulating workspace config to loosen restrictions
- Supply chain attacks via cloned repos

All workspace policies are configured in the gateway config, which only administrators can modify.
