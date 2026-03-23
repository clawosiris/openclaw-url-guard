## Why

Current E2E tests use a mock harness (`tests/e2e/harness.ts`) that simulates the OpenClaw runtime context. While this catches logic bugs in the plugin itself, it does not verify the plugin/gateway integration boundary: plugin loading, config schema validation, tool registration, the full request path (agent → plugin → native tool → response), or plugin lifecycle (init/cleanup). Integration bugs at this boundary could ship undetected.

Ref: https://github.com/clawosiris/openclaw-url-guard/issues/9

## What Changes

- Add a new **integration test tier** that spins up a real OpenClaw gateway with the plugin configured, sends requests via the gateway API, and verifies blocking behavior end-to-end.
- Tests run as a subprocess-based architecture: Vitest manages the gateway lifecycle (start, health check, test, teardown).
- Deterministic by default: URLhaus tests use a shipped fixture feed, not the live feed.
- Gated behind `INTEGRATION_TESTS=true` env var and a dedicated `npm run test:integration` script.
- CI runs integration tests on `main` pushes only (not PRs) due to resource cost.

## Capabilities

### New Capabilities
- `e2e-real-instance`: Integration test framework that manages OpenClaw gateway lifecycle and verifies plugin behavior through the real gateway API. Covers gateway startup/shutdown, config injection, request routing, allowlist/blocklist/hybrid enforcement, SSRF protection, URLhaus blocking, error handling, and structured block response validation.

### Modified Capabilities
<!-- None — purely additive -->

## Impact

- **New files**:
  - `tests/integration/` — test files, gateway lifecycle helpers, fixtures
  - `tests/integration/fixtures/urlhaus-sample.csv` — static URLhaus feed snapshot
  - `openspec/specs/e2e-real-instance/spec.md` — the specification
- **Modified files**:
  - `package.json` — add `test:integration` script
  - `.forgejo/workflows/ci.yaml` — add integration test CI job (main-only)
  - `docs/testing.md` — document integration test tier
  - `README.md` — update testing section
- **Dependencies**: Requires OpenClaw gateway binary available in PATH during tests
- **No breaking changes**: purely additive
