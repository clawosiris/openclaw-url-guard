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
      reason: 'malware_download',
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
      reason: 'urlhaus lookup failed (503)',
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
      reason: 'not in allowlist',
    });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(invokeMock).not.toHaveBeenCalled();
  });
});
