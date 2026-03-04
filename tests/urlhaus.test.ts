import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { lookupUrlhaus } from '../src/filters/urlhaus';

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
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    globalThis.fetch = vi.fn() as unknown as typeof fetch;
  });

  afterEach(() => {
    vi.restoreAllMocks();
    globalThis.fetch = originalFetch;
  });

  it('marks URL as listed when URLhaus reports a match', async () => {
    const fetchMock = vi.mocked(globalThis.fetch);
    fetchMock.mockResolvedValue(
      mockUrlhausResponse(true, 200, {
        query_status: 'ok',
        threat: 'malware_download',
      })
    );

    const result = await lookupUrlhaus('https://bad.example/payload');

    expect(result).toEqual({
      listed: true,
      unavailable: false,
      reason: 'malware_download',
    });
    expect(fetchMock).toHaveBeenCalledWith(
      'https://urlhaus-api.abuse.ch/v1/url/',
      expect.objectContaining({
        method: 'POST',
      })
    );
  });

  it('adds feed signals for URLhaus status and Spamhaus DBL category', async () => {
    const fetchMock = vi.mocked(globalThis.fetch);
    fetchMock.mockResolvedValue(
      mockUrlhausResponse(true, 200, {
        query_status: 'ok',
        url_status: 'online',
        threat: 'malware_download',
        blacklists: {
          spamhaus_dbl: 'phishing_domain',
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
          category: 'online',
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
