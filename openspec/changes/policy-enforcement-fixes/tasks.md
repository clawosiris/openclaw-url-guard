# Policy Enforcement Fixes - Tasks

## Phase 1: Fix safeFetch.ts
- [ ] Locate scoring decision logic in safeFetch.ts
- [ ] Add isAllowed() check BEFORE scoring evaluation
- [ ] Ensure blocked URLs return early with proper reason
- [ ] Verify existing tests still pass

## Phase 2: Fix safeSearch.ts
- [ ] Locate scoring decision logic in safeSearch.ts
- [ ] Add isAllowed() check BEFORE scoring evaluation
- [ ] Ensure blocked URLs return early with proper reason

## Phase 3: Add Regression Tests
- [ ] Create tests/policy-scoring.test.ts
- [ ] Test: blocklisted URL blocked even with high score
- [ ] Test: non-allowlisted URL blocked even with high score
- [ ] Test: allowlisted URL with passing score proceeds
- [ ] Test: allowlisted URL with failing score blocked

## Phase 4: Documentation
- [ ] Update docs/openclaw-integration.md with hook limitations section
- [ ] Explain hook vs tool-wrapper security model
- [ ] Recommend disabling native tools for full protection

## Phase 5: Verify & Ship
- [ ] Run npm run build
- [ ] Run npm test
- [ ] Commit with conventional commit format
- [ ] Push branch
