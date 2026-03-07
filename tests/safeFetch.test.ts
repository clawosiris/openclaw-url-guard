/**
 * @file safeFetch.test.ts
 * @description Unit tests for the safe_web_fetch tool handler.
 *
 * The safe_web_fetch tool is a security-wrapped version of the native web_fetch
 * tool. It enforces URL policy, checks threat feeds, and applies trust scoring
 * before delegating to the underlying fetch operation.
 *
 * Test categories:
 * 1. URLhaus threat feed integration
 * 2. Trust scoring mode behavior
 *
 * Note: These tests mock the global fetch for URLhaus API calls and
 * the runtime.tools.invoke for the underlying web_fetch delegation.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { safeWebFetchTool } from '../src/tools/safeFetch';
import type { ToolContext } from '../src/types';

/**
 * Helper to create mock URLhaus API responses.
 */
function mockUrlhausResponse(
  ok: boolean,
  status: number,
  payload: Record<string, unknown>
): Response {
  return {
    ok,
    status,
    json: vi.fn().mockResolvedValue(payload),
  } as unknown as Response;
}

/**
 * Helper to create a ToolContext with the given config.
 *
 * Creates mocks for:
 * - runtime.tools.invoke: Mock for delegating to native web_fetch
 * - logger.warn: Mock for logging suspicious URL warnings
 *
 * Also disables SSRF validation (DNS/redirect checks) to isolate
 * the tests to just the threat feed and scoring logic.
 *
 * @param config - Plugin configuration to use
 * @returns Object with the context and the invoke mock for assertions
 */
function createContext(config: ToolContext['config']): {
  ctx: ToolContext;
  invokeMock: ReturnType<typeof vi.fn>;
} {
  const invokeMock = vi.fn().mockResolvedValue({ ok: true });
  const mergedConfig = {
    ...(config ?? {}),
    ssrf: {
      validateDns: false, // Disable for isolated testing
      validateRedirects: false,
      ...(config?.ssrf ?? {}),
    },
  };

  return {
    ctx: {
      config: mergedConfig,
      runtime: {
        tools: {
          invoke: invokeMock,
        },
      },
      logger: {
        warn: vi.fn(),
      },
    },
    invokeMock,
  };
}

/**
 * URLhaus integration tests for safe_web_fetch.
 *
 * These tests verify the interaction between URL policy, URLhaus lookups,
 * and the fail-open/fail-closed modes.
 */
describe('safeWebFetchTool URLhaus integration', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    globalThis.fetch = vi.fn() as unknown as typeof fetch;
  });

  afterEach(() => {
    vi.restoreAllMocks();
    globalThis.fetch = originalFetch;
  });

  /**
   * Test: Block URL when URLhaus reports a match
   *
   * Even if a URL passes the local allowlist, it should be blocked
   * if URLhaus flags it as malicious.
   *
   * Steps:
   * 1. URL passes allowlist check (docs.python.org is in allowlist)
   * 2. URLhaus lookup returns a match (malware_download)
   * 3. Request is blocked before delegation to web_fetch
   */
  it('blocks when URLhaus lists the URL', async () => {
    const fetchMock = vi.mocked(globalThis.fetch);
    fetchMock.mockResolvedValue(
      mockUrlhausResponse(true, 200, {
        query_status: 'ok',
        threat: 'malware_download',
      })
    );
    const { ctx, invokeMock } = createContext({
      mode: 'allowlist',
      allowlist: ['docs.python.org'],
      threatFeeds: {
        urlhaus: true,
        mode: 'fail-open',
      },
    });

    const result = await safeWebFetchTool.handler({ url: 'https://docs.python.org/3/' }, ctx);

    // Should return a block response
    expect(result).toEqual({
      error: 'URL blocked by policy',
      hostname: 'docs.python.org',
    });
    // Should NOT delegate to native web_fetch
    expect(invokeMock).not.toHaveBeenCalled();
  });

  /**
   * Test: Fail-open mode allows URL when URLhaus is unavailable
   *
   * In fail-open mode, if the URLhaus API fails, the URL is allowed
   * (assuming it passes local policy). This prioritizes availability
   * over security.
   *
   * Use case: Production environments where blocking legitimate traffic
   * due to a third-party API outage is unacceptable.
   */
  it('allows URL when URLhaus fails in fail-open mode', async () => {
    const fetchMock = vi.mocked(globalThis.fetch);
    fetchMock.mockResolvedValue(mockUrlhausResponse(false, 503, {}));
    const { ctx, invokeMock } = createContext({
      mode: 'allowlist',
      allowlist: ['docs.python.org'],
      threatFeeds: {
        urlhaus: true,
        mode: 'fail-open', // Allow when feed unavailable
      },
    });

    await safeWebFetchTool.handler({ url: 'https://docs.python.org/3/' }, ctx);

    // Should delegate to native web_fetch
    expect(invokeMock).toHaveBeenCalledWith('web_fetch', { url: 'https://docs.python.org/3/' });
  });

  /**
   * Test: Fail-closed mode blocks URL when URLhaus is unavailable
   *
   * In fail-closed mode, if the URLhaus API fails, the URL is blocked.
   * This prioritizes security over availability.
   *
   * Use case: High-security environments where it's better to block
   * potentially legitimate traffic than risk allowing malware.
   */
  it('blocks URL when URLhaus fails in fail-closed mode', async () => {
    const fetchMock = vi.mocked(globalThis.fetch);
    fetchMock.mockResolvedValue(mockUrlhausResponse(false, 503, {}));
    const { ctx, invokeMock } = createContext({
      mode: 'allowlist',
      allowlist: ['docs.python.org'],
      threatFeeds: {
        urlhaus: true,
        mode: 'fail-closed', // Block when feed unavailable
      },
    });

    const result = await safeWebFetchTool.handler({ url: 'https://docs.python.org/3/' }, ctx);

    expect(result).toEqual({
      error: 'URL blocked by policy',
      hostname: 'docs.python.org',
    });
    expect(invokeMock).not.toHaveBeenCalled();
  });

  /**
   * Test: Skip URLhaus lookup when URL is already blocked by local policy
   *
   * Performance optimization: If the URL fails the local allowlist/blocklist
   * check, there's no need to query URLhaus.
   *
   * This reduces unnecessary API calls and improves response time for
   * obviously-blocked URLs.
   */
  it('does not call URLhaus when local policy already blocks URL', async () => {
    const fetchMock = vi.mocked(globalThis.fetch);
    const { ctx, invokeMock } = createContext({
      mode: 'allowlist',
      allowlist: ['docs.python.org'],
      threatFeeds: {
        urlhaus: true,
        mode: 'fail-closed',
      },
    });

    const result = await safeWebFetchTool.handler({ url: 'https://evil.example' }, ctx);

    // Blocked by local policy (not in allowlist)
    expect(result).toEqual({
      error: 'URL blocked by policy',
      hostname: 'evil.example',
    });
    // URLhaus should NOT be called - early exit optimization
    expect(fetchMock).not.toHaveBeenCalled();
    expect(invokeMock).not.toHaveBeenCalled();
  });
});

/**
 * Scoring mode tests for safe_web_fetch.
 *
 * These tests verify the trust scoring behavior, including:
 * - Blocking when score is below minimum
 * - Allowing suspicious scores with warnings
 * - Skipping threat feeds for trusted scores
 */
describe('safeWebFetchTool scoring mode', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    globalThis.fetch = vi.fn() as unknown as typeof fetch;
  });

  afterEach(() => {
    vi.restoreAllMocks();
    globalThis.fetch = originalFetch;
  });

  /**
   * Test: Block and return score metadata when score is below minimum
   *
   * When scoring is enabled and a URL's calculated score is below the
   * configured minScore, the URL is blocked. With verboseErrors enabled,
   * the response includes detailed scoring information for debugging.
   *
   * The response includes:
   * - error: Standard block message
   * - hostname: The blocked hostname
   * - reason: Why it was blocked (score vs threshold)
   * - score: The calculated final score
   * - scoreSources: Breakdown of score components
   */
  it('blocks and returns score metadata when score is below minScore', async () => {
    const fetchMock = vi.mocked(globalThis.fetch);
    fetchMock.mockResolvedValue(
      mockUrlhausResponse(true, 200, {
        query_status: 'ok',
        url_status: 'online',
        threat: 'malware_download',
      })
    );
    const { ctx, invokeMock } = createContext({
      mode: 'allowlist',
      allowlist: ['docs.python.org'],
      threatFeeds: {
        urlhaus: true,
        mode: 'fail-open',
      },
      scoring: {
        enabled: true,
        defaultScore: 0,
        minScore: -6,
        rules: [],
      },
      logging: {
        verboseErrors: true, // Include score details in response
      },
    });

    const result = await safeWebFetchTool.handler({ url: 'https://docs.python.org/3/' }, ctx);

    expect(result).toEqual({
      error: 'URL blocked by policy',
      hostname: 'docs.python.org',
      reason: 'trust score -10 below minimum -6',
      score: -10,
      scoreSources: [
        {
          score: -10,
          source: 'urlhaus:online', // Active malware = -10
          reason: 'malware_download',
        },
      ],
    });
    expect(invokeMock).not.toHaveBeenCalled();
  });

  /**
   * Test: Allow suspicious scores with warning
   *
   * Scores in the "suspicious" range (-3 to -6) are allowed but logged
   * as warnings. This enables monitoring without blocking.
   *
   * Use case: Gradual rollout of new rules, or domains under investigation.
   */
  it('allows suspicious scores and logs a warning', async () => {
    const { ctx, invokeMock } = createContext({
      mode: 'allowlist',
      allowlist: ['docs.python.org'],
      scoring: {
        enabled: true,
        defaultScore: 0,
        minScore: -6,
        rules: [{ domain: 'docs.python.org', score: -4, reason: 'temporary watchlist' }],
      },
      logging: {
        enabled: true,
        logBlocked: true,
      },
    });

    await safeWebFetchTool.handler({ url: 'https://docs.python.org/3/' }, ctx);

    // Should be allowed (score -4 >= minScore -6)
    expect(invokeMock).toHaveBeenCalledWith('web_fetch', { url: 'https://docs.python.org/3/' });

    // Should log a warning about the suspicious score
    expect(ctx.logger?.warn).toHaveBeenCalledWith('safe_web_fetch suspicious URL allowed', {
      hostname: 'docs.python.org',
      score: -4,
      scoreSources: [
        {
          score: -4,
          source: 'static:docs.python.org',
          reason: 'temporary watchlist',
        },
      ],
    });
  });

  /**
   * Test: Skip threat feed lookup for trusted scores
   *
   * When a URL has a high static trust score (>= 7), the threat feed
   * lookup is skipped entirely. This is an optimization for highly
   * trusted domains like official documentation sites.
   *
   * Benefits:
   * - Reduced latency for trusted domains
   * - Reduced API calls to threat feeds
   * - Consistent behavior regardless of feed availability
   */
  it('skips threat feed lookup for trusted scores', async () => {
    const fetchMock = vi.mocked(globalThis.fetch);
    const { ctx, invokeMock } = createContext({
      mode: 'allowlist',
      allowlist: ['docs.python.org'],
      threatFeeds: {
        urlhaus: true,
        mode: 'fail-closed',
      },
      scoring: {
        enabled: true,
        defaultScore: 0,
        minScore: -6,
        rules: [{ domain: 'docs.python.org', score: 8 }], // Trusted score
      },
    });

    await safeWebFetchTool.handler({ url: 'https://docs.python.org/3/' }, ctx);

    // URLhaus should NOT be called for trusted domains
    expect(fetchMock).not.toHaveBeenCalled();
    // Request should be allowed
    expect(invokeMock).toHaveBeenCalledWith('web_fetch', { url: 'https://docs.python.org/3/' });
  });
});
