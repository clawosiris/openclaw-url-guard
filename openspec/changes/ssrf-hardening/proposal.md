## Why

Security code review (issue #15) identified three HIGH-severity SSRF bypass vulnerabilities:

1. **localhost hostname bypass**: `http://localhost/` is allowed even with `blockPrivateIps: true` because private-IP detection only matches IP patterns, not hostnames like `localhost`.

2. **DNS rebinding / attacker-controlled DNS**: A permitted hostname can resolve to internal IPs (127.0.0.1, 169.254.169.254, etc.) and still pass policy because validation is hostname-pattern only with no pre-connect DNS/IP verification.

3. **Redirect-chain SSRF**: Initial URL can be public but redirect to internal targets. Guard validates only the input URL with no post-redirect policy enforcement.

Ref: https://github.com/clawosiris/openclaw-url-guard/issues/15

## What Changes

### 1. Block localhost and special hostnames
- Treat `localhost`, `*.localhost`, `localhost.localdomain`, and `.local` TLD as blocked when `blockPrivateIps` is enabled.
- Add case-insensitive matching.

### 2. DNS resolution validation (pre-connect)
- Before allowing fetch, resolve the hostname to IP addresses.
- Block if any resolved IP is in private/reserved ranges.
- Use Node's `dns.promises.lookup()` with `{ all: true }` to get all addresses.

### 3. Redirect-chain validation
- Disable automatic redirects in fetch.
- Handle redirects manually, validating each hop against policy.
- Enforce maximum redirect depth (default: 10).
- Block protocol downgrades (https → http) and cross-origin redirects to private IPs.

### 4. Additional hardening
- Sanitize URLs before logging (strip control characters).
- Add comprehensive tests for all bypass scenarios.

## Capabilities

### New Capabilities
- `ssrf-dns-validation`: Pre-connect DNS resolution with IP validation against private/reserved ranges.
- `ssrf-redirect-validation`: Manual redirect handling with per-hop policy enforcement.
- `ssrf-hostname-blocking`: Block special hostnames (localhost, .local) when blockPrivateIps enabled.

### Modified Capabilities
- `private-ip-blocking`: Extended to cover hostnames, not just IP literals.

## Impact

- **New files**:
  - `src/filters/dns.ts` — DNS resolution and IP validation
  - `src/filters/redirect.ts` — Redirect chain handler with validation
  - `tests/ssrf-bypass.test.ts` — Comprehensive SSRF bypass tests
  - `openspec/specs/ssrf-hardening/spec.md` — Specification

- **Modified files**:
  - `src/filters/matcher.ts` — Add localhost/hostname blocking
  - `src/tools/safeFetch.ts` — Integrate DNS check and redirect handling
  - `src/index.ts` — Sanitize log output
  - `docs/configuration.md` — Document new SSRF protections

- **Config additions**:
  - `ssrf.validateDns` (boolean, default: true) — Enable DNS resolution validation
  - `ssrf.validateRedirects` (boolean, default: true) — Enable redirect chain validation
  - `ssrf.maxRedirects` (number, default: 10) — Maximum redirect hops

- **Breaking changes**: None — new protections are enabled by default but existing behavior preserved for edge cases via config flags.
