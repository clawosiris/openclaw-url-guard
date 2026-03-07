/**
 * @file safeSearch.test.ts
 * @description Unit tests for the safe_web_search tool handler.
 *
 * The safe_web_search tool wraps the native web_search tool and filters
 * the returned search results based on URL policy. Unlike safe_web_fetch,
 * it does NOT call threat feeds for each result URL (performance reasons).
 *
 * Key behaviors:
 * - Delegates to native web_search for the actual search
 * - Filters results post-search based on hostname policy
 * - Applies trust scoring when enabled
 * - Does NOT call URLhaus for individual result URLs
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { safeWebSearchTool } from '../src/tools/safeSearch';
import type { ToolContext } from '../src/types';

/**
 * Threat feed behavior tests for safe_web_search.
 */
describe('safeWebSearchTool threat feed behavior', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    globalThis.fetch = vi.fn() as unknown as typeof fetch;
  });

  afterEach(() => {
    vi.restoreAllMocks();
    globalThis.fetch = originalFetch;
  });

  /**
   * Test: URLhaus is NOT called during search result filtering
   *
   * For performance reasons, the search tool does not query URLhaus
   * for each result URL. Search results can contain many URLs, and
   * making an API call for each would be too slow.
   *
   * Instead, filtering relies only on local policy (allowlist/blocklist).
   *
   * Security note: If you need threat feed protection for search results,
   * the agent should use safe_web_fetch to access individual URLs, which
   * WILL check URLhaus.
   */
  it('does not call URLhaus while filtering search results', async () => {
    const fetchMock = vi.mocked(globalThis.fetch);
    // Mock the native web_search to return mixed results
    const invokeMock = vi
      .fn()
      .mockResolvedValue([{ url: 'https://docs.python.org/3/' }, { url: 'https://evil.example' }]);

    const ctx: ToolContext = {
      config: {
        mode: 'allowlist',
        allowlist: ['docs.python.org'],
        threatFeeds: {
          urlhaus: true,
          mode: 'fail-closed',
        },
      },
      runtime: {
        tools: {
          invoke: invokeMock,
        },
      },
    };

    const result = await safeWebSearchTool.handler({}, ctx);

    // Only the allowlisted URL should be returned
    expect(result).toEqual([{ url: 'https://docs.python.org/3/' }]);

    // URLhaus (fetch) should NOT have been called
    expect(fetchMock).not.toHaveBeenCalled();
  });

  /**
   * Test: Filter by trust score when scoring is enabled
   *
   * When scoring is enabled, search results are filtered based on their
   * calculated trust score. URLs below minScore are removed.
   *
   * This test verifies:
   * 1. High-scoring URLs (trusted.example = 8) are kept
   * 2. Low-scoring URLs (risky.example = -8) are removed
   * 3. Neutral URLs (neutral.example = 0) are kept (0 >= -6)
   */
  it('filters by trust score when scoring is enabled', async () => {
    // Mock web_search to return 3 URLs with different trust levels
    const invokeMock = vi
      .fn()
      .mockResolvedValue([
        { url: 'https://trusted.example' },
        { url: 'https://risky.example' },
        { url: 'https://neutral.example' },
      ]);

    const ctx: ToolContext = {
      config: {
        mode: 'allowlist',
        allowlist: ['*.example'], // All three pass allowlist
        scoring: {
          enabled: true,
          defaultScore: 0, // neutral.example gets this
          minScore: -6,
          rules: [
            { domain: 'trusted.example', score: 8 }, // High trust
            { domain: 'risky.example', score: -8 }, // Below minScore
          ],
        },
      },
      runtime: {
        tools: {
          invoke: invokeMock,
        },
      },
    };

    const result = await safeWebSearchTool.handler({}, ctx);

    // risky.example should be filtered out (score -8 < minScore -6)
    expect(result).toEqual([
      { url: 'https://trusted.example' },
      { url: 'https://neutral.example' },
    ]);
  });
});
