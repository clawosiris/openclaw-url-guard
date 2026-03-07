/**
 * @file urlhaus.test.ts
 * @description Unit tests for the URLhaus threat feed integration.
 *
 * URLhaus (https://urlhaus.abuse.ch) is a community-driven threat intelligence
 * project that tracks malware distribution URLs. This integration allows the
 * plugin to automatically block known-malicious URLs.
 *
 * Key behaviors tested:
 * - Successful malware URL detection
 * - Feed signal extraction (URLhaus status, Spamhaus DBL)
 * - Clean URL handling (no match)
 * - API failure handling (graceful degradation)
 * - Network failure handling
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { lookupUrlhaus } from '../src/filters/urlhaus';

/**
 * Helper to create mock Response objects for URLhaus API responses.
 *
 * @param ok - Whether the response status is in the 2xx range
 * @param status - HTTP status code
 * @param payload - JSON response body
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

describe('lookupUrlhaus', () => {
  // Save original fetch for restoration after tests
  const originalFetch = globalThis.fetch;

  /**
   * Before each test: Replace global fetch with a mock.
   * This prevents actual network requests during testing.
   */
  beforeEach(() => {
    globalThis.fetch = vi.fn() as unknown as typeof fetch;
  });

  /**
   * After each test: Restore original fetch and clear mocks.
   */
  afterEach(() => {
    vi.restoreAllMocks();
    globalThis.fetch = originalFetch;
  });

  /**
   * Test: Successful malware URL detection
   *
   * When URLhaus returns a match (query_status: 'ok'), the function should:
   * 1. Mark the URL as listed
   * 2. Extract the threat type (e.g., 'malware_download')
   * 3. Make a POST request to the URLhaus API
   *
   * The POST request sends the URL in form-encoded format as required by
   * the URLhaus API specification.
   */
  it('marks URL as listed when URLhaus reports a match', async () => {
    const fetchMock = vi.mocked(globalThis.fetch);
    fetchMock.mockResolvedValue(
      mockUrlhausResponse(true, 200, {
        query_status: 'ok',
        threat: 'malware_download',
      })
    );

    const result = await lookupUrlhaus('https://bad.example/payload');

    // Verify the result structure
    expect(result).toEqual({
      listed: true,
      unavailable: false,
      reason: 'malware_download',
    });

    // Verify the API was called correctly
    expect(fetchMock).toHaveBeenCalledWith(
      'https://urlhaus-api.abuse.ch/v1/url/',
      expect.objectContaining({
        method: 'POST',
      })
    );
  });

  /**
   * Test: Feed signal extraction
   *
   * URLhaus responses can include additional metadata:
   * - url_status: Whether the malware is currently 'online' or 'offline'
   * - blacklists.spamhaus_dbl: Spamhaus DBL category if listed
   *
   * These are extracted as feed signals for the scoring engine to use.
   * Multiple signals can be returned for a single URL.
   */
  it('adds feed signals for URLhaus status and Spamhaus DBL category', async () => {
    const fetchMock = vi.mocked(globalThis.fetch);
    fetchMock.mockResolvedValue(
      mockUrlhausResponse(true, 200, {
        query_status: 'ok',
        url_status: 'online', // Malware is currently active
        threat: 'malware_download',
        blacklists: {
          spamhaus_dbl: 'phishing_domain', // Also listed in Spamhaus DBL
        },
      })
    );

    const result = await lookupUrlhaus('https://bad.example/payload');

    expect(result).toEqual({
      listed: true,
      unavailable: false,
      reason: 'malware_download',
      feedSignals: [
        {
          feed: 'urlhaus',
          category: 'online', // Active malware - highest severity
          reason: 'malware_download',
        },
        {
          feed: 'spamhaus',
          category: 'phishing_domain',
          reason: 'spamhaus_dbl phishing_domain',
        },
      ],
    });
  });

  /**
   * Test: Clean URL handling
   *
   * When URLhaus has no record of the URL (query_status: 'no_results'),
   * the function should return a clean result.
   *
   * This is the expected case for most legitimate URLs.
   */
  it('marks URL as not listed when URLhaus returns no match', async () => {
    const fetchMock = vi.mocked(globalThis.fetch);
    fetchMock.mockResolvedValue(mockUrlhausResponse(true, 200, { query_status: 'no_results' }));

    const result = await lookupUrlhaus('https://clean.example');

    expect(result).toEqual({
      listed: false,
      unavailable: false,
      reason: undefined,
    });
  });

  /**
   * Test: API failure handling
   *
   * When the URLhaus API returns an error status code (e.g., 503 Service
   * Unavailable), the function should:
   * 1. Mark the feed as unavailable (NOT the URL as listed)
   * 2. Preserve the error information for fail-closed/fail-open decisions
   *
   * This allows the calling code to decide whether to block (fail-closed)
   * or allow (fail-open) when the feed is unavailable.
   */
  it('marks feed as unavailable on API failure', async () => {
    const fetchMock = vi.mocked(globalThis.fetch);
    fetchMock.mockResolvedValue(mockUrlhausResponse(false, 503, {}));

    const result = await lookupUrlhaus('https://unknown.example');

    expect(result).toEqual({
      listed: false,
      unavailable: true,
      reason: 'urlhaus lookup failed (503)',
    });
  });

  /**
   * Test: Network failure handling
   *
   * When the fetch itself fails (network error, DNS failure, etc.),
   * the function should catch the exception and return an unavailable
   * result rather than throwing.
   *
   * This graceful degradation prevents network issues from crashing
   * the entire plugin.
   */
  it('marks feed as unavailable on network failure', async () => {
    const fetchMock = vi.mocked(globalThis.fetch);
    fetchMock.mockRejectedValue(new Error('network down'));

    const result = await lookupUrlhaus('https://unknown.example');

    expect(result).toEqual({
      listed: false,
      unavailable: true,
      reason: 'urlhaus lookup unavailable',
    });
  });
});
