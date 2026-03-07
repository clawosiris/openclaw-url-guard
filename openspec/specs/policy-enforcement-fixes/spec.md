# Policy Enforcement Fixes Specification

## Overview

This spec fixes two HIGH priority security issues where URL policy (allowlist/blocklist) can be bypassed.

## 1. Enforce Policy Before Scoring

### Problem

In `safeFetch.ts` (lines ~117, ~129) and `safeSearch.ts` (lines ~37, ~63), when `scoring.enabled=true`, the code flow is:

```
1. Extract hostname
2. If scoring enabled → calculate score → decide based on score
3. If scoring disabled → check isAllowed
```

This means with scoring enabled, `isAllowed()` is never called, and blocklisted URLs can pass if they have a passing score.

### Solution

Always call `isAllowed()` first, regardless of scoring:

```
1. Extract hostname
2. Check isAllowed() → if blocked, return blocked response
3. If scoring enabled → calculate score → apply score-based decision
4. If scoring disabled → already passed isAllowed, proceed
```

### Implementation - safeFetch.ts

Find the section where scoring decision is made and ensure `isAllowed()` check happens first:

```typescript
// BEFORE (vulnerable)
if (config.scoring?.enabled) {
  const scoreResult = await calculateScore(url, hostname, config, feedResults);
  if (scoreResult.finalScore < (config.scoring.minScore ?? -6)) {
    return blockedResponse(config, hostname, 'score below threshold', scoreResult);
  }
  // proceeds without checking isAllowed
}

// AFTER (fixed)
// Always check policy first
if (!isAllowed(url, config)) {
  const reason = getBlockReason(url, config);
  return blockedResponse(config, hostname, reason);
}

// Then apply scoring if enabled
if (config.scoring?.enabled) {
  const scoreResult = await calculateScore(url, hostname, config, feedResults);
  if (scoreResult.finalScore < (config.scoring.minScore ?? -6)) {
    return blockedResponse(config, hostname, 'score below threshold', scoreResult);
  }
}
```

### Implementation - safeSearch.ts

Apply the same pattern to `safeSearch.ts`:

```typescript
// Always check policy first for any URL parameter
if (params.url) {
  const hostname = extractHostname(params.url);
  if (hostname && !isAllowed(params.url, config)) {
    const reason = getBlockReason(params.url, config);
    return { error: 'URL blocked by policy', reason };
  }
}

// Then apply scoring if enabled and URL present
if (config.scoring?.enabled && params.url) {
  // ... scoring logic
}
```

## 2. Document Hook Limitations

### Problem

The `before_tool_call` hook in `index.ts` only inspects `event.params.url`. When `web_search` is called with just a `query` parameter (the normal case), no URL check occurs. The hook passes the call through, and the agent receives search results containing URLs it may then fetch.

### Solution

This is a fundamental limitation of the hook-based approach — we can't inspect search results without an `after_tool_call` hook. Document this clearly:

### Documentation Update - docs/openclaw-integration.md

Add a section:

```markdown
## Security Model: Hook vs Tool Wrapper

### Hook Mode (before_tool_call)

The plugin can intercept `web_fetch` and `web_search` via the `before_tool_call` hook. This provides:

- ✅ URL validation for `web_fetch` calls
- ✅ URL validation if `web_search` includes a `url` parameter
- ⚠️ **Limitation**: Normal `web_search(query=...)` calls pass through without URL checks

**Why?** The hook fires *before* the tool executes. For search queries, there's no URL to check yet — URLs appear in the *results*.

### Tool Wrapper Mode (Recommended for Full Protection)

For complete URL policy enforcement:

1. **Disable native tools** in your agent config:
   ```yaml
   tools:
     deny:
       - web_fetch
       - web_search
   ```

2. **Use guarded tools** provided by this plugin:
   - `safe_web_fetch` — enforces policy before fetching
   - `safe_web_search` — enforces policy on search, though result URLs are not filtered

### Defense in Depth

For maximum security:
- Use tool wrappers (`safe_web_fetch`, `safe_web_search`)
- Disable native `web_fetch` and `web_search`
- Enable `blockPrivateIps: true` (default)
- Enable SSRF protections: `ssrf.validateDns: true`, `ssrf.validateRedirects: true`
```

## 3. Test Cases

### Policy + Scoring Interaction Tests

Add to `tests/scoring.test.ts` or create `tests/policy-scoring.test.ts`:

```typescript
describe('policy enforcement with scoring enabled', () => {
  it('blocks blocklisted URL even with high score', async () => {
    const config: UrlGuardConfig = {
      mode: 'blocklist',
      blocklist: ['evil.com'],
      blockPrivateIps: true,
      scoring: {
        enabled: true,
        defaultScore: 10,  // High default score
        minScore: -6,
      },
    };

    const { ctx, invokeMock } = createContext(config);
    const result = await safeWebFetchTool.handler(
      { url: 'https://evil.com/page' },
      ctx
    );

    expect(result.error).toBe('URL blocked by policy');
    expect(invokeMock).not.toHaveBeenCalled();
  });

  it('blocks URL not in allowlist even with high score', async () => {
    const config: UrlGuardConfig = {
      mode: 'allowlist',
      allowlist: ['good.com'],
      blockPrivateIps: true,
      scoring: {
        enabled: true,
        defaultScore: 10,
        minScore: -6,
      },
    };

    const { ctx, invokeMock } = createContext(config);
    const result = await safeWebFetchTool.handler(
      { url: 'https://notlisted.com/page' },
      ctx
    );

    expect(result.error).toBe('URL blocked by policy');
    expect(invokeMock).not.toHaveBeenCalled();
  });

  it('allows allowlisted URL and applies scoring', async () => {
    const config: UrlGuardConfig = {
      mode: 'allowlist',
      allowlist: ['good.com'],
      blockPrivateIps: true,
      scoring: {
        enabled: true,
        defaultScore: 5,
        minScore: -6,
      },
    };

    const { ctx, invokeMock } = createContext(config);
    await safeWebFetchTool.handler(
      { url: 'https://good.com/page' },
      ctx
    );

    expect(invokeMock).toHaveBeenCalled();
  });

  it('blocks allowlisted URL if score too low', async () => {
    const config: UrlGuardConfig = {
      mode: 'allowlist',
      allowlist: ['*.example.com'],
      blockPrivateIps: true,
      scoring: {
        enabled: true,
        defaultScore: 0,
        minScore: 5,  // Require high score
        rules: [
          { domain: 'suspicious.example.com', score: -10, reason: 'known bad' }
        ],
      },
    };

    const { ctx, invokeMock } = createContext(config);
    const result = await safeWebFetchTool.handler(
      { url: 'https://suspicious.example.com/page' },
      ctx
    );

    expect(result.error).toBe('URL blocked by policy');
    expect(result.reason).toContain('score');
    expect(invokeMock).not.toHaveBeenCalled();
  });
});
```

## Acceptance Criteria

- [ ] `isAllowed()` called before scoring in `safeFetch.ts`
- [ ] `isAllowed()` called before scoring in `safeSearch.ts`
- [ ] Blocklisted URL blocked even with high score
- [ ] Non-allowlisted URL blocked even with high score
- [ ] Documentation updated with hook limitations
- [ ] Regression tests added for policy+scoring interaction
- [ ] All existing tests pass
