# Tasks

## Phase 1: Infrastructure

- [ ] Create `tests/integration/helpers/gateway.ts` — gateway lifecycle (start, stop, health check, PID tracking, cleanup)
- [ ] Create `tests/integration/helpers/config.ts` — temp config file generation from `UrlGuardConfig`
- [ ] Create `tests/integration/helpers/client.ts` — HTTP client for sending tool calls to gateway
- [ ] Create `tests/integration/fixtures/urlhaus-sample.csv` — static URLhaus feed snapshot (5-10 entries)
- [ ] Add `test:integration` script to `package.json` (sets `INTEGRATION_TESTS=true`, runs vitest on `tests/integration/`)

## Phase 2: Core Test Suites

- [ ] Create `tests/integration/allowlist.test.ts` — allowlist enforcement (allowed, blocked, wildcard, bare domain)
- [ ] Create `tests/integration/blocklist.test.ts` — blocklist enforcement (blocked, unlisted passes)
- [ ] Create `tests/integration/hybrid.test.ts` — hybrid mode (allowed+not-blocked passes, allowed+blocked rejected, not-in-allowlist rejected)
- [ ] Create `tests/integration/ssrf.test.ts` — SSRF protection (localhost, link-local, IPv6 loopback, cloud metadata)
- [ ] Create `tests/integration/urlhaus.test.ts` — URLhaus fixture-based blocking

## Phase 3: Error Handling & Validation

- [ ] Create `tests/integration/config-validation.test.ts` — malformed config errors (missing mode, invalid mode, missing allowlist)
- [ ] Create `tests/integration/error-handling.test.ts` — gateway error behavior, structured block response format validation

## Phase 4: CI & Documentation

- [ ] Add `test-integration-real` job to `.forgejo/workflows/ci.yaml` (main-only, 5min timeout, depends on unit+e2e)
- [ ] Create `docs/testing.md` — document all test tiers, local setup, env var gating
- [ ] Update `README.md` testing section — reference integration tier, `npm run test:integration`

## Dependencies

- Phase 2 depends on Phase 1 (helpers must exist)
- Phase 3 depends on Phase 1
- Phase 4 can start after Phase 1 (CI job) or after Phase 3 (docs)
