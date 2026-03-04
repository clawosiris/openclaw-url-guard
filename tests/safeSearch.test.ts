import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { safeWebSearchTool } from '../src/tools/safeSearch';
import type { ToolContext } from '../src/types';

describe('safeWebSearchTool threat feed behavior', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    globalThis.fetch = vi.fn() as unknown as typeof fetch;
  });

  afterEach(() => {
    vi.restoreAllMocks();
    globalThis.fetch = originalFetch;
  });

  it('does not call URLhaus while filtering search results', async () => {
    const fetchMock = vi.mocked(globalThis.fetch);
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

    expect(result).toEqual([{ url: 'https://docs.python.org/3/' }]);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
