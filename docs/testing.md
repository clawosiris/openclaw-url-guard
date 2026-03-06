# Testing

This project has three test tiers:

1. Unit tests (`tests/*.test.ts`) for pure logic.
2. E2E mock tests (`tests/e2e/**`) for plugin behavior with a mocked OpenClaw runtime.
3. E2E integration tests (`tests/integration/**`) that start a real `openclaw gateway` process.

## Run All Tests

```bash
npm test
```

## Run Mock E2E Tests

```bash
npm run test:e2e
```

## Run Real Integration Tests

Integration tests are opt-in and gated behind `INTEGRATION_TESTS=true`.

```bash
npm run test:integration
```

Equivalent manual command:

```bash
INTEGRATION_TESTS=true npx vitest run tests/integration/
```

If `INTEGRATION_TESTS` is not `"true"`, integration suites are skipped gracefully.

## Local Integration Prerequisites

- `openclaw` binary in `PATH`
- plugin built (`npm run build`)
- optional overrides:
  - `OPENCLAW_PLUGIN_NAME` (default: `@llnvd/openclaw-url-guard`)
  - `OPENCLAW_PLUGIN_PATH` (if the gateway must load plugin from a local path)
  - `OPENCLAW_TOOL_PATH` (tool-call endpoint override)
  - `OPENCLAW_HEALTH_PATH` (health endpoint override)
  - `URLHAUS_FIXTURE_FILE` (fixture CSV path for deterministic URLhaus checks)

## CI

Workflow file: `.forgejo/workflows/ci.yaml`

- `test-unit` and `test-e2e` run on pushes and PRs.
- `test-integration-real` runs only on pushes to `main`, depends on unit+e2e, and has a 5-minute timeout.
