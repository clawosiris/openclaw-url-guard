# SSRF Hardening Implementation Tasks

## Phase 1: Hostname Blocking
- [ ] Add localhost/special hostname detection to `src/filters/matcher.ts`
- [ ] Handle case-insensitive matching for `localhost`, `*.localhost`, `.local`
- [ ] Add tests for hostname-based SSRF bypass attempts
- [ ] Update `isPrivateIp` to also check `isPrivateHostname`

## Phase 2: DNS Resolution Validation
- [ ] Create `src/filters/dns.ts` with DNS resolution logic
- [ ] Implement `resolveAndValidate(hostname)` function
- [ ] Check all resolved IPs against private/reserved ranges
- [ ] Handle DNS resolution timeouts gracefully (fail-closed)
- [ ] Add DNS validation tests with mocked resolver

## Phase 3: Redirect Chain Validation
- [ ] Create `src/filters/redirect.ts` with redirect handler
- [ ] Implement manual redirect following with per-hop validation
- [ ] Add `maxRedirects` config option
- [ ] Validate each redirect target against full policy (hostname + DNS)
- [ ] Block protocol downgrades (https → http)
- [ ] Add redirect chain tests (including to private IPs)

## Phase 4: Integration & Hardening
- [ ] Integrate DNS and redirect validation into `safeFetch.ts`
- [ ] Add config schema fields for new options
- [ ] Sanitize URLs in log output (strip control chars)
- [ ] Update documentation
- [ ] Create comprehensive SSRF bypass test suite

## Phase 5: Spec & PR
- [ ] Write detailed spec in `openspec/specs/ssrf-hardening/spec.md`
- [ ] Update CHANGELOG
- [ ] Create PR with conventional commit message
