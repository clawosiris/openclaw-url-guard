## Why

Security review (issue #14) identified two HIGH priority policy bypass vulnerabilities:

1. **Allowlist/Blocklist bypass when scoring enabled**: When `scoring.enabled=true`, the safe_web_fetch and safe_web_search tools make allow/block decisions based on score alone, skipping hostname allowlist/blocklist enforcement. URLs that should be denied by policy can pass if their score is above threshold.

2. **web_search hook doesn't enforce URL policy**: The `before_tool_call` hook only checks `event.params.url`. Normal `web_search` calls use `query` parameter, not `url`, so the hook check is skipped entirely.

Ref: https://github.com/clawosiris/openclaw-url-guard/issues/14

## What Changes

### 1. Always enforce allowlist/blocklist before scoring
- In `safeFetch.ts` and `safeSearch.ts`, call `isAllowed()` BEFORE checking score
- Treat scoring as an additional signal, not a replacement for policy
- Only proceed to scoring if URL passes base policy check

### 2. Document web_search hook limitation
- The hook-based interception cannot fully guard `web_search` since results contain URLs the agent may follow
- Add clear documentation that hook mode has limitations
- Recommend using `safe_web_search` tool with native `web_search` disabled for full protection

## Capabilities

### Modified Capabilities
- `safe-web-fetch`: Enforce allowlist/blocklist before scoring evaluation
- `safe-web-search`: Enforce allowlist/blocklist before scoring evaluation

### Documentation Updates
- Add security limitations section to docs
- Clarify hook vs tool-wrapper security model

## Impact

- **Modified files**:
  - `src/tools/safeFetch.ts` — enforce isAllowed before scoring
  - `src/tools/safeSearch.ts` — enforce isAllowed before scoring
  - `docs/openclaw-integration.md` — document hook limitations
  - `tests/scoring.test.ts` — add regression tests for policy+scoring interaction

- **No breaking changes**: Fixes incorrect behavior where policy was bypassed
