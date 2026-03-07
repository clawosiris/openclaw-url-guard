# Usage Modes

`@llnvd/openclaw-url-guard` evaluates hostnames in one of three modes.

## `allowlist`

Behavior:

- allow only hostnames matching `allowlist`
- deny everything else

Use when:

- agent web access should be tightly controlled

Example:

```yaml
config:
  mode: allowlist
  allowlist:
    - docs.python.org
    - "*.wikipedia.org"
```

Results:

- `https://docs.python.org/3/` -> allowed
- `https://en.wikipedia.org/wiki/URL` -> allowed
- `https://wikipedia.org/wiki/URL` -> blocked (`*.wikipedia.org` does not include apex)
- `https://example.com` -> blocked

## `blocklist`

Behavior:

- deny hostnames matching `blocklist`
- allow everything else

Use when:

- you want broad web access with targeted restrictions

Example:

```yaml
config:
  mode: blocklist
  blocklist:
    - phishing.example
    - "*.malware.test"
```

Results:

- `https://safe.example` -> allowed
- `https://phishing.example/login` -> blocked
- `https://cdn.malware.test/payload` -> blocked

## `hybrid`

Behavior:

- URL must be in `allowlist`
- URL must not be in `blocklist`

Use when:

- you want an allowlist baseline with explicit deny overrides

Example:

```yaml
config:
  mode: hybrid
  allowlist:
    - "*.example.com"
  blocklist:
    - admin.example.com
```

Results:

- `https://docs.example.com` -> allowed
- `https://admin.example.com` -> blocked (blocklist wins)
- `https://outside.example` -> blocked (not in allowlist)

## Matching Notes

- matching is hostname-based only (ports, paths, query strings do not affect pattern match)
- hostnames are case-insensitive
- invalid URLs are blocked

## `safe_web_search` Filtering

`safe_web_search` runs native `web_search` first, then filters results by mode:

- keeps entries whose `url` or `link` hostname is allowed
- leaves entries without `url`/`link` unchanged
- preserves non-array results as returned by native tool

## `safe_web_fetch` Blocking Response

Blocked fetches return:

```json
{
  "error": "URL blocked by policy",
  "hostname": "blocked.example",
  "reason": "not in allowlist"
}
```

Common `reason` values:

- `missing URL`
- `invalid URL`
- `not in allowlist`
- `in blocklist`
- URLhaus threat reason (when enabled)

## Threat Feed Failure Modes (`safe_web_fetch`)

When `threatFeeds.urlhaus: true`, URLhaus runs only after local policy allows the URL.

- `threatFeeds.mode: fail-open` (default): if URLhaus lookup fails, fetch proceeds.
- `threatFeeds.mode: fail-closed`: if URLhaus lookup fails, fetch is blocked.

## SSRF Protections (`safe_web_fetch`)

When `blockPrivateIps: true` (default), the following protections apply:

**Hostname blocking:**
- `localhost`, `*.localhost`, `localhost.localdomain`
- `*.local` (mDNS/Bonjour)

**DNS resolution validation** (`ssrf.validateDns: true`, default):
- Resolves hostname before fetch
- Blocks if any resolved IP is private/reserved
- Fails closed on DNS errors/timeouts

**Redirect validation** (`ssrf.validateRedirects: true`, default):
- Validates each redirect hop against policy and DNS checks
- Blocks protocol downgrades (HTTPS → HTTP) by default
- Enforces `ssrf.maxRedirects` limit (default: 10)

These protections prevent SSRF attacks where an attacker controls DNS or uses redirects to reach internal services.
