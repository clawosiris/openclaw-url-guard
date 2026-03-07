import { describe, expect, it, vi } from 'vitest';
import { safeWebFetchTool } from '../src/tools/safeFetch';
import { safeWebSearchTool } from '../src/tools/safeSearch';
import type { ToolContext, UrlGuardConfig } from '../src/types';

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

describe('policy enforcement with scoring enabled (safe_web_fetch)', () => {
  it('blocks blocklisted URL even with high score', async () => {
    const config: UrlGuardConfig = {
      mode: 'blocklist',
      blocklist: ['evil.com'],
      blockPrivateIps: true,
      scoring: {
        enabled: true,
        defaultScore: 10,
        minScore: -6,
      },
    };

    const { ctx, invokeMock } = createFetchContext(config);
    const result = await safeWebFetchTool.handler({ url: 'https://evil.com/page' }, ctx);

    expect(result).toEqual({
      error: 'URL blocked by policy',
      hostname: 'evil.com',
    });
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

    const { ctx, invokeMock } = createFetchContext(config);
    const result = await safeWebFetchTool.handler({ url: 'https://notlisted.com/page' }, ctx);

    expect(result).toEqual({
      error: 'URL blocked by policy',
      hostname: 'notlisted.com',
    });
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

    const { ctx, invokeMock } = createFetchContext(config);
    await safeWebFetchTool.handler({ url: 'https://good.com/page' }, ctx);

    expect(invokeMock).toHaveBeenCalledWith('web_fetch', { url: 'https://good.com/page' });
  });

  it('blocks allowlisted URL if score is too low', async () => {
    const config: UrlGuardConfig = {
      mode: 'allowlist',
      allowlist: ['*.example.com'],
      blockPrivateIps: true,
      scoring: {
        enabled: true,
        defaultScore: 0,
        minScore: 5,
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

describe('policy enforcement with scoring enabled (safe_web_search)', () => {
  it('filters blocklisted results even with high score', async () => {
    const invokeMock = vi
      .fn()
      .mockResolvedValue([{ url: 'https://evil.com/page' }, { url: 'https://good.com/page' }]);

    const ctx: ToolContext = {
      config: {
        mode: 'blocklist',
        blocklist: ['evil.com'],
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

    expect(result).toEqual([{ url: 'https://good.com/page' }]);
  });

  it('filters non-allowlisted results even with high score', async () => {
    const invokeMock = vi
      .fn()
      .mockResolvedValue([{ url: 'https://notlisted.com/page' }, { url: 'https://good.com/page' }]);

    const ctx: ToolContext = {
      config: {
        mode: 'allowlist',
        allowlist: ['good.com'],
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

    expect(result).toEqual([{ url: 'https://good.com/page' }]);
  });
});
