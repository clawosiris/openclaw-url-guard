import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { safeWebFetchTool } from '../src/tools/safeFetch';
import type { ToolContext } from '../src/types';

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

function createContext(config: ToolContext['config']): {
  ctx: ToolContext;
  invokeMock: ReturnType<typeof vi.fn>;
} {
  const invokeMock = vi.fn().mockResolvedValue({ ok: true });
  const mergedConfig = {
    ...(config ?? {}),
    ssrf: {
      validateDns: false,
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

describe('safeWebFetchTool URLhaus integration', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    globalThis.fetch = vi.fn() as unknown as typeof fetch;
  });

  afterEach(() => {
    vi.restoreAllMocks();
    globalThis.fetch = originalFetch;
  });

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

    expect(result).toEqual({
      error: 'URL blocked by policy',
      hostname: 'docs.python.org',
    });
    expect(invokeMock).not.toHaveBeenCalled();
  });

  it('allows URL when URLhaus fails in fail-open mode', async () => {
    const fetchMock = vi.mocked(globalThis.fetch);
    fetchMock.mockResolvedValue(mockUrlhausResponse(false, 503, {}));
    const { ctx, invokeMock } = createContext({
      mode: 'allowlist',
      allowlist: ['docs.python.org'],
      threatFeeds: {
        urlhaus: true,
        mode: 'fail-open',
      },
    });

    await safeWebFetchTool.handler({ url: 'https://docs.python.org/3/' }, ctx);

    expect(invokeMock).toHaveBeenCalledWith('web_fetch', { url: 'https://docs.python.org/3/' });
  });

  it('blocks URL when URLhaus fails in fail-closed mode', async () => {
    const fetchMock = vi.mocked(globalThis.fetch);
    fetchMock.mockResolvedValue(mockUrlhausResponse(false, 503, {}));
    const { ctx, invokeMock } = createContext({
      mode: 'allowlist',
      allowlist: ['docs.python.org'],
      threatFeeds: {
        urlhaus: true,
        mode: 'fail-closed',
      },
    });

    const result = await safeWebFetchTool.handler({ url: 'https://docs.python.org/3/' }, ctx);

    expect(result).toEqual({
      error: 'URL blocked by policy',
      hostname: 'docs.python.org',
    });
    expect(invokeMock).not.toHaveBeenCalled();
  });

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

    expect(result).toEqual({
      error: 'URL blocked by policy',
      hostname: 'evil.example',
    });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(invokeMock).not.toHaveBeenCalled();
  });
});

describe('safeWebFetchTool scoring mode', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    globalThis.fetch = vi.fn() as unknown as typeof fetch;
  });

  afterEach(() => {
    vi.restoreAllMocks();
    globalThis.fetch = originalFetch;
  });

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
        verboseErrors: true,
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
          source: 'urlhaus:online',
          reason: 'malware_download',
        },
      ],
    });
    expect(invokeMock).not.toHaveBeenCalled();
  });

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

    expect(invokeMock).toHaveBeenCalledWith('web_fetch', { url: 'https://docs.python.org/3/' });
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
        rules: [{ domain: 'docs.python.org', score: 8 }],
      },
    });

    await safeWebFetchTool.handler({ url: 'https://docs.python.org/3/' }, ctx);

    expect(fetchMock).not.toHaveBeenCalled();
    expect(invokeMock).toHaveBeenCalledWith('web_fetch', { url: 'https://docs.python.org/3/' });
  });
});
