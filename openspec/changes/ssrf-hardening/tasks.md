# SSRF Hardening Implementation Tasks

## Phase 1: Hostname Blocking
- [x] Add localhost/special hostname detection to `src/filters/matcher.ts`
- [x] Handle case-insensitive matching for `localhost`, `*.localhost`, `.local`
- [x] Add tests for hostname-based SSRF bypass attempts
- [x] Update `isPrivateIp` to also check `isPrivateHostname`

## Phase 2: DNS Resolution Validation
- [x] Create `src/filters/dns.ts` with DNS resolution logic
- [x] Implement `resolveAndValidate(hostname)` function
- [x] Check all resolved IPs against private/reserved ranges
- [x] Handle DNS resolution timeouts gracefully (fail-closed)
- [x] Add DNS validation tests with mocked resolver

## Phase 3: Redirect Chain Validation
- [x] Create `src/filters/redirect.ts` with redirect handler
- [x] Implement manual redirect following with per-hop validation
- [x] Add `maxRedirects` config option
- [x] Validate each redirect target against full policy (hostname + DNS)
- [x] Block protocol downgrades (https → http)
- [x] Add redirect chain tests (including to private IPs)

## Phase 4: Integration & Hardening
- [x] Integrate DNS and redirect validation into `safeFetch.ts`
- [x] Add config schema fields for new options
- [x] Sanitize URLs in log output (strip control chars)
- [x] Update documentation
- [x] Create comprehensive SSRF bypass test suite

## Phase 5: Spec & PR
- [x] Write detailed spec in `openspec/specs/ssrf-hardening/spec.md`
- [ ] Update CHANGELOG
- [ ] Create PR with conventional commit message
