import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { validateDnsResolution } from '../src/filters/dns';
import { fetchWithRedirectValidation } from '../src/filters/redirect';
import { isAllowed } from '../src/filters/matcher';
import { safeWebFetchTool } from '../src/tools/safeFetch';
import type { ToolContext, UrlGuardConfig } from '../src/types';

vi.mock('dns/promises', () => ({
  lookup: vi.fn(),
}));

import { lookup } from 'dns/promises';

const lookupMock = vi.mocked(lookup);

function createContext(config: UrlGuardConfig): {
  ctx: ToolContext;
  invokeMock: ReturnType<typeof vi.fn>;
} {
  const invokeMock = vi.fn().mockResolvedValue({ ok: true });
  return {
    ctx: {
      config,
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

describe('hostname-based SSRF blocking', () => {
  const config: UrlGuardConfig = {
    mode: 'blocklist',
    blocklist: [],
    blockPrivateIps: true,
  };

  it('blocks localhost variants and .local domains', () => {
    expect(isAllowed('http://localhost/path', config)).toBe(false);
    expect(isAllowed('http://LOCALHOST/path', config)).toBe(false);
    expect(isAllowed('http://api.localhost/path', config)).toBe(false);
    expect(isAllowed('http://localhost.localdomain/path', config)).toBe(false);
    expect(isAllowed('http://printer.local/path', config)).toBe(false);
  });
});

describe('DNS resolution validation', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.clearAllMocks();
  });

  it('blocks hostname resolving to 127.0.0.1', async () => {
    lookupMock.mockResolvedValueOnce([{ address: '127.0.0.1', family: 4 }]);

    const result = await validateDnsResolution('evil.attacker.com');
    expect(result.allowed).toBe(false);
    expect(result.blockedAddress).toBe('127.0.0.1');
  });

  it('blocks hostname resolving to 169.254.169.254', async () => {
    lookupMock.mockResolvedValueOnce([{ address: '169.254.169.254', family: 4 }]);

    const result = await validateDnsResolution('metadata.attacker.com');
    expect(result.allowed).toBe(false);
    expect(result.blockedAddress).toBe('169.254.169.254');
  });

  it('fails closed on DNS timeout', async () => {
    vi.useFakeTimers();
    lookupMock.mockImplementationOnce(
      () => new Promise(() => {}) as Promise<{ address: string; family: number }[]>
    );

    const resultPromise = validateDnsResolution('timeout.test', 1);
    await vi.advanceTimersByTimeAsync(1);

    await expect(resultPromise).resolves.toMatchObject({
      allowed: false,
      error: 'DNS resolution timed out',
    });
  });
});

describe('redirect chain validation', () => {
  const originalFetch = globalThis.fetch;
  const config: UrlGuardConfig = {
    mode: 'blocklist',
    blocklist: [],
    blockPrivateIps: true,
    ssrf: {
      validateDns: false,
    },
  };

  beforeEach(() => {
    globalThis.fetch = vi.fn() as unknown as typeof fetch;
  });

  afterEach(() => {
    vi.restoreAllMocks();
    globalThis.fetch = originalFetch;
  });

  it('blocks redirect to localhost', async () => {
    vi.mocked(globalThis.fetch).mockResolvedValueOnce(
      new Response(null, { status: 302, headers: { Location: 'http://localhost/admin' } })
    );

    const result = await fetchWithRedirectValidation('http://example.com', config);
    expect(result.allowed).toBe(false);
    expect(result.blockReason).toContain('private');
  });

  it('blocks protocol downgrade by default', async () => {
    vi.mocked(globalThis.fetch).mockResolvedValueOnce(
      new Response(null, { status: 302, headers: { Location: 'http://example.com/landing' } })
    );

    const result = await fetchWithRedirectValidation('https://example.com', config);
    expect(result.allowed).toBe(false);
    expect(result.blockReason).toContain('downgrade');
  });

  it('blocks after max redirects', async () => {
    vi.mocked(globalThis.fetch).mockResolvedValue(
      new Response(null, { status: 302, headers: { Location: '/next' } })
    );

    const result = await fetchWithRedirectValidation('http://loop.test/start', config, {}, 2);
    expect(result.allowed).toBe(false);
    expect(result.blockReason).toContain('too many');
  });
});

describe('safe fetch SSRF integration', () => {
  afterEach(() => {
    vi.clearAllMocks();
  });

  it('blocks when DNS resolves to private address', async () => {
    lookupMock.mockResolvedValueOnce([{ address: '127.0.0.1', family: 4 }]);
    const { ctx, invokeMock } = createContext({
      mode: 'blocklist',
      blocklist: [],
      ssrf: {
        validateDns: true,
        validateRedirects: false,
      },
      logging: {
        verboseErrors: true,
      },
    });

    const result = await safeWebFetchTool.handler({ url: 'http://public.example/path' }, ctx);

    expect(result).toEqual({
      error: 'URL blocked by policy',
      hostname: 'public.example',
      reason: 'DNS resolved to private IP: 127.0.0.1',
    });
    expect(invokeMock).not.toHaveBeenCalled();
  });
});
