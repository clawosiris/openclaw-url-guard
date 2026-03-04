# Testing

This project uses Vitest for unit and end-to-end integration tests.

## Run all tests

```bash
npm test
```

## Run E2E suite only

```bash
npm run test:e2e
```

## Run URLhaus live E2E test

The live URLhaus test is skipped by default to keep CI deterministic.
Enable it explicitly:

```bash
E2E_NETWORK_TESTS=true npm run test:e2e
```

## CI workflow

Forgejo workflow file:

- `.forgejo/workflows/e2e.yaml`

It runs dependency install, build, unit tests, and E2E tests.
