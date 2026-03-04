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

## CI Pipeline (Codeberg Actions)

The project uses Codeberg's hosted Forgejo Actions runners for continuous integration.

Workflow file: `.forgejo/workflows/ci.yaml`

### Jobs

| Job | Runner | Description |
|-----|--------|-------------|
| **lint** | `codeberg-tiny` | Runs `npm run lint` and `npm run format:check` |
| **build** | `codeberg-tiny` | Compiles TypeScript with `npm run build` |
| **test-unit** | `codeberg-small` | Runs unit tests (excludes E2E) |
| **test-e2e** | `codeberg-small` | Runs E2E test suite |
| **test-integration** | `codeberg-small` | Live URLhaus tests (main branch only) |

### Pipeline Flow

```
push/PR
   │
   ├─► lint ──────┐
   │              ├─► test-unit ──┐
   └─► build ─────┘               │
                  │               ├─► test-integration (main only)
                  └─► test-e2e ───┘
```

### Runner Specs

Codeberg provides hosted runners with the following specs:

| Label | CPU | RAM | Timeout |
|-------|-----|-----|---------|
| `codeberg-tiny` | 1 | 2GB | 2 min |
| `codeberg-small` | 2 | 4GB | 5 min |
| `codeberg-medium` | 4 | 8GB | 10 min |

### Live Feed Tests

The `test-integration` job only runs on pushes to `main` (not on PRs) to avoid:
- URLhaus API rate limiting
- Non-deterministic test results in PR checks
- Unnecessary network traffic

To run live feed tests locally:

```bash
E2E_NETWORK_TESTS=true npm run test:e2e
```

## Test Structure

```
tests/
├── matcher.test.ts       # Hostname matching, allowlist/blocklist
├── scoring.test.ts       # Trust score calculation
├── urlhaus.test.ts       # URLhaus lookup (mocked)
├── safeFetch.test.ts     # safe_web_fetch tool
├── safeSearch.test.ts    # safe_web_search tool
├── security.test.ts      # SSRF, protocol validation, timeout
└── e2e/
    ├── harness.ts        # Test context factory
    ├── fixtures/
    │   ├── config.ts     # Test configurations
    │   └── test-urls.ts  # URL test data
    └── cases/
        ├── trusted-bypass.test.ts
        ├── blocklist-block.test.ts
        ├── urlhaus-live.test.ts
        ├── scoring-suspicious.test.ts
        └── backward-compat.test.ts
```
