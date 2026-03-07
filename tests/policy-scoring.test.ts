/**
 * @file policy-scoring.test.ts
 * @description Tests for policy enforcement BEFORE scoring evaluation.
 *
 * This test suite addresses a critical security finding from review #14:
 * Policy (allowlist/blocklist) must be enforced BEFORE scoring is evaluated.
 *
 * The vulnerability: When scoring was enabled, decisions were made by score
 * alone, allowing URLs denied by policy to pass if they had high scores.
 *
 * Correct behavior (tested here):
 * 1. First, check allowlist/blocklist policy
 * 2. If blocked by policy → BLOCKED (score is irrelevant)
 * 3. If allowed by policy → then apply scoring
 * 4. If score below minScore → BLOCKED
 * 5. Otherwise → ALLOWED
 *
 * This ensures that explicit policy decisions cannot be bypassed by
 * manipulating scores.
 */

import { describe, expect, it, vi } from 'vitest';
import { safeWebFetchTool } from '../src/tools/safeFetch';
import { safeWebSearchTool } from '../src/tools/safeSearch';
import type { ToolContext, UrlGuardConfig } from '../src/types';

/**
 * Helper to create a ToolContext for fetch tests with SSRF validation disabled.
 */
function createFetchContext(config: UrlGuardConfig): {
  ctx: ToolContext;
  invokeMock: ReturnType<typeof vi.fn>;
} {
  const invokeMock = vi.fn().mockResolvedValue({ ok: true });

  return {
    ctx: {
      config: {
        ...config,
        ssrf: {
          validateDns: false,
          validateRedirects: false,
          ...(config.ssrf ?? {}),
        },
      },
      runtime: {
        tools: {
          invoke: invokeMock,
        },
      },
      logger: {
        info: vi.fn(),
        warn: vi.fn(),
      },
    },
    invokeMock,
  };
}

/**
 * Policy enforcement tests for safe_web_fetch.
 *
 * These tests verify that policy (allowlist/blocklist) is enforced
 * BEFORE scoring is even considered. A high score should NEVER override
 * an explicit policy denial.
 */
describe('policy enforcement with scoring enabled (safe_web_fetch)', () => {
  /**
   * Test: Blocklisted URL is blocked even with maximum trust score
   *
   * Attack scenario: An attacker adds a malicious domain to the blocklist.
   * Later, that domain gets a high default score (e.g., due to being a
   * well-known service that was compromised).
   *
   * Expected: The blocklist entry takes precedence. The URL is blocked
   * regardless of its high score.
   */
  it('blocks blocklisted URL even with high score', async () => {
    const config: UrlGuardConfig = {
      mode: 'blocklist',
      blocklist: ['evil.com'], // Explicitly blocklisted
      blockPrivateIps: true,
      scoring: {
        enabled: true,
        defaultScore: 10, // High default score
        minScore: -6,
      },
    };

    const { ctx, invokeMock } = createFetchContext(config);
    const result = await safeWebFetchTool.handler({ url: 'https://evil.com/page' }, ctx);

    // Must be blocked by policy, not allowed by score
    expect(result).toEqual({
      error: 'URL blocked by policy',
      hostname: 'evil.com',
    });
    expect(invokeMock).not.toHaveBeenCalled();
  });

  /**
   * Test: URL not in allowlist is blocked even with high score
   *
   * In allowlist mode, ONLY allowlisted URLs are permitted. A high score
   * cannot grant access to non-allowlisted domains.
   *
   * This is critical for high-security environments where the allowlist
   * is the definitive list of permitted domains.
   */
  it('blocks URL not in allowlist even with high score', async () => {
    const config: UrlGuardConfig = {
      mode: 'allowlist',
      allowlist: ['good.com'], // Only good.com is allowed
      blockPrivateIps: true,
      scoring: {
        enabled: true,
        defaultScore: 10, // High default score for unknown domains
        minScore: -6,
      },
    };

    const { ctx, invokeMock } = createFetchContext(config);
    const result = await safeWebFetchTool.handler({ url: 'https://notlisted.com/page' }, ctx);

    // Must be blocked (not in allowlist), regardless of score
    expect(result).toEqual({
      error: 'URL blocked by policy',
      hostname: 'notlisted.com',
    });
    expect(invokeMock).not.toHaveBeenCalled();
  });

  /**
   * Test: Allowlisted URL with acceptable score is allowed
   *
   * When a URL passes policy checks AND has an acceptable score,
   * the request proceeds normally.
   */
  it('allows allowlisted URL and applies scoring', async () => {
    const config: UrlGuardConfig = {
      mode: 'allowlist',
      allowlist: ['good.com'],
      blockPrivateIps: true,
      scoring: {
        enabled: true,
        defaultScore: 5, // Above minScore
        minScore: -6,
      },
    };

    const { ctx, invokeMock } = createFetchContext(config);
    await safeWebFetchTool.handler({ url: 'https://good.com/page' }, ctx);

    // URL passes policy AND scoring → allowed
    expect(invokeMock).toHaveBeenCalledWith('web_fetch', { url: 'https://good.com/page' });
  });

  /**
   * Test: Allowlisted URL blocked if score is too low
   *
   * This verifies that scoring DOES apply after policy checks pass.
   * Even an allowlisted domain can be blocked if its score is below
   * the minimum threshold.
   *
   * Use case: A previously trusted domain is flagged by a threat feed
   * or explicitly given a low score.
   */
  it('blocks allowlisted URL if score is too low', async () => {
    const config: UrlGuardConfig = {
      mode: 'allowlist',
      allowlist: ['*.example.com'], // Domain is allowlisted
      blockPrivateIps: true,
      scoring: {
        enabled: true,
        defaultScore: 0,
        minScore: 5, // High threshold
        rules: [{ domain: 'suspicious.example.com', score: -10, reason: 'known bad' }],
      },
      logging: {
        verboseErrors: true,
      },
    };

    const { ctx, invokeMock } = createFetchContext(config);
    const result = await safeWebFetchTool.handler(
      { url: 'https://suspicious.example.com/page' },
      ctx
    );

    // Passes policy (in allowlist) but fails scoring
    expect(result).toEqual({
      error: 'URL blocked by policy',
      hostname: 'suspicious.example.com',
      reason: 'trust score -10 below minimum 5',
      score: -10,
      scoreSources: [
        {
          score: -10,
          source: 'static:suspicious.example.com',
          reason: 'known bad',
        },
      ],
    });
    expect(invokeMock).not.toHaveBeenCalled();
  });
});

/**
 * Policy enforcement tests for safe_web_search.
 *
 * Search result filtering follows the same policy-first principle:
 * URLs failing policy are removed regardless of score.
 */
describe('policy enforcement with scoring enabled (safe_web_search)', () => {
  /**
   * Test: Blocklisted results are filtered even with high score
   *
   * Search results from blocklisted domains should be removed,
   * regardless of what score they would have received.
   */
  it('filters blocklisted results even with high score', async () => {
    // Mock search returning a mix of good and blocklisted results
    const invokeMock = vi
      .fn()
      .mockResolvedValue([{ url: 'https://evil.com/page' }, { url: 'https://good.com/page' }]);

    const ctx: ToolContext = {
      config: {
        mode: 'blocklist',
        blocklist: ['evil.com'],
        scoring: {
          enabled: true,
          defaultScore: 10, // High score wouldn't save it
          minScore: -6,
        },
      },
      runtime: {
        tools: {
          invoke: invokeMock,
        },
      },
      logger: {
        info: vi.fn(),
      },
    };

    const result = await safeWebSearchTool.handler({ query: 'anything' }, ctx);

    // evil.com should be filtered out despite high default score
    expect(result).toEqual([{ url: 'https://good.com/page' }]);
  });

  /**
   * Test: Non-allowlisted results are filtered even with high score
   *
   * In allowlist mode, only results from allowlisted domains are kept.
   */
  it('filters non-allowlisted results even with high score', async () => {
    const invokeMock = vi
      .fn()
      .mockResolvedValue([{ url: 'https://notlisted.com/page' }, { url: 'https://good.com/page' }]);

    const ctx: ToolContext = {
      config: {
        mode: 'allowlist',
        allowlist: ['good.com'], // notlisted.com is not here
        scoring: {
          enabled: true,
          defaultScore: 10,
          minScore: -6,
        },
      },
      runtime: {
        tools: {
          invoke: invokeMock,
        },
      },
      logger: {
        info: vi.fn(),
      },
    };

    const result = await safeWebSearchTool.handler({ query: 'anything' }, ctx);

    // notlisted.com filtered because it's not in allowlist
    expect(result).toEqual([{ url: 'https://good.com/page' }]);
  });
});
