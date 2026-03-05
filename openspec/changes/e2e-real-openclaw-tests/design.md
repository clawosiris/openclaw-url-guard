# Design

## Context

The openclaw-url-guard plugin is an OpenClaw security plugin that intercepts URL-related tool calls (web_fetch, web_search) and enforces allowlist/blocklist/hybrid security policies. Current tests verify plugin logic in isolation using a mock harness. The gap is integration testing against a real OpenClaw gateway to catch boundary bugs.

The plugin's existing test structure:
- `tests/*.test.ts` — unit tests (matcher, scoring, security, URLhaus, safe fetch)
- `tests/e2e/` — mock-harness E2E tests (trusted bypass, blocklist block, scoring, backward compat)
- `tests/integration.test.ts` — plugin structure validation (not real integration)

CI runs on Codeberg with Forgejo Actions using `codeberg-tiny` and `codeberg-small` runners.

## Goals / Non-Goals

**Goals:**
- Verify plugin loads and registers correctly in a real OpenClaw gateway
- Verify the full request path: tool call → plugin intercept → policy decision → response
- Verify config schema validation produces clear errors on malformed input
- Verify SSRF protection works through the real stack
- Test with deterministic URLhaus fixture data
- Each test gets its own gateway instance for isolation
- Hard timeout guards and crash cleanup for gateway processes
- Gated behind env var; separate npm script; main-only CI

**Non-Goals:**
- No hot-reload testing (OpenClaw doesn't support it; test restart-with-new-config instead)
- No performance benchmarking (large allowlist stress tests are out of scope for v1)
- No testing of OpenClaw internals — only the plugin boundary
- No live URLhaus feed in integration tests (use fixture; live feed stays in existing main-only job)

## Decisions

### 1. Gateway lifecycle: subprocess with port 0

**Choice:** Spawn `openclaw gateway` as a child process with a dynamically assigned port (port 0 or find-free-port). Health-check via HTTP poll with exponential backoff (max 30s). Kill on test teardown.

Each test suite (`describe` block) gets its own gateway instance with its own temp config file. This ensures full isolation — no ordering dependencies, no shared state.

**Cleanup strategy:** Register `process.on('exit')` handler to kill any orphaned gateway processes. Also use `afterAll` hooks. Track PIDs in a Set for belt-and-suspenders cleanup.

**Alternatives considered:**
- Shared gateway across tests — faster but creates flaky ordering dependencies
- Docker-based — heavyweight, unavailable on Codeberg runners

### 2. Test structure: `tests/integration/`

```
tests/integration/
├── helpers/
│   ├── gateway.ts        # Start/stop/health-check gateway
│   ├── config.ts         # Generate temp config files
│   └── client.ts         # HTTP client for gateway API
├── fixtures/
│   └── urlhaus-sample.csv  # Static URLhaus feed snapshot
├── allowlist.test.ts
├── blocklist.test.ts
├── hybrid.test.ts
├── ssrf.test.ts
├── urlhaus.test.ts
├── config-validation.test.ts
└── error-handling.test.ts
```

Mirrors existing `tests/e2e/` pattern with a `helpers/` directory for shared infrastructure.

### 3. Block response assertion schema

All blocking tests SHALL assert on a structured response, not just "it failed":

```typescript
interface BlockResponse {
  blocked: true;
  reason: string;    // e.g. "not in allowlist", "in blocklist", "private IP blocked"
  url: string;       // the blocked URL
  policy: string;    // "allowlist" | "blocklist" | "hybrid"
}
```

This schema is derived from the existing `getBlockReason()` function in `src/filters/matcher.ts`.

### 4. URLhaus testing: fixture-only

Ship `tests/integration/fixtures/urlhaus-sample.csv` containing 5-10 known-malicious URLs from a URLhaus snapshot. Configure the plugin to load this file instead of the live feed. This makes tests deterministic and avoids network dependency.

### 5. CI: same `ci.yaml`, new job

Add a `test-integration-real` job to the existing `.forgejo/workflows/ci.yaml`:
- Depends on `test-unit` and `test-e2e`
- Condition: `github.event_name == 'push' && github.ref == 'refs/heads/main'`
- Timeout: 5 minutes
- Runs: `npm run test:integration`
- Requires OpenClaw gateway binary (install step or pre-installed on runner)

### 6. Gating

- `npm run test:integration` script in package.json
- Script checks for `INTEGRATION_TESTS=true` env var; skips gracefully if unset
- CI job sets the env var explicitly
- Local developers opt-in by setting the env var

## Risks

- **OpenClaw gateway availability on CI runners**: Codeberg runners may not have OpenClaw pre-installed. Mitigation: add an install step, or skip integration tests if binary not found.
- **Gateway startup time**: If slow, tests will be slow. Mitigation: 30s timeout, parallel test suites where possible.
- **Port conflicts**: Mitigated by port 0 / find-free-port.
