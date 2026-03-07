# Policy Enforcement Fixes - Tasks

## Phase 1: Fix safeFetch.ts
- [x] Locate scoring decision logic in safeFetch.ts
- [x] Add isAllowed() check BEFORE scoring evaluation
- [x] Ensure blocked URLs return early with proper reason
- [x] Verify existing tests still pass

## Phase 2: Fix safeSearch.ts
- [x] Locate scoring decision logic in safeSearch.ts
- [x] Add isAllowed() check BEFORE scoring evaluation
- [x] Ensure blocked URLs return early with proper reason

## Phase 3: Add Regression Tests
- [x] Create tests/policy-scoring.test.ts
- [x] Test: blocklisted URL blocked even with high score
- [x] Test: non-allowlisted URL blocked even with high score
- [x] Test: allowlisted URL with passing score proceeds
- [x] Test: allowlisted URL with failing score blocked

## Phase 4: Documentation
- [x] Update docs/openclaw-integration.md with hook limitations section
- [x] Explain hook vs tool-wrapper security model
- [x] Recommend disabling native tools for full protection

## Phase 5: Verify & Ship
- [x] Run npm run build
- [x] Run npm test
- [x] Commit with conventional commit format
- [x] Push branch
