import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { extractHostname, getBlockReason, isAllowed } from '../src/filters/matcher';
import { lookupUrlhaus } from '../src/filters/urlhaus';
import { safeWebFetchTool } from '../src/tools/safeFetch';
import type { ToolContext, UrlGuardConfig } from '../src/types';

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

describe('security hardening', () => {
  describe('protocol scheme validation', () => {
    it('blocks non-http protocols', () => {
      expect(extractHostname('javascript:alert(1)')).toBeNull();
      expect(extractHostname('data:text/plain,hi')).toBeNull();
      expect(extractHostname('file:///etc/passwd')).toBeNull();
      expect(extractHostname('ftp://example.com/file.txt')).toBeNull();
    });
  });

  describe('private/internal IP blocking', () => {
    const config: UrlGuardConfig = {
      mode: 'blocklist',
      blocklist: [],
      blockPrivateIps: true,
    };

    it('blocks localhost and private ranges', () => {
      expect(isAllowed('http://127.0.0.1', config)).toBe(false);
      expect(isAllowed('http://10.1.2.3', config)).toBe(false);
      expect(isAllowed('http://192.168.1.20', config)).toBe(false);
      expect(isAllowed('http://169.254.10.10', config)).toBe(false);
      expect(isAllowed('http://[::1]', config)).toBe(false);
    });

    it('blocks cloud metadata endpoint', () => {
      const url = 'http://169.254.169.254/latest/meta-data';
      expect(isAllowed(url, config)).toBe(false);
      expect(getBlockReason(url, config)).toBe('private or internal hostname/IP blocked');
    });
  });

  describe('URLhaus timeout handling', () => {
    const originalFetch = globalThis.fetch;

    beforeEach(() => {
      vi.useFakeTimers();
      globalThis.fetch = vi.fn((_, init?: RequestInit) => {
        const signal = init?.signal as AbortSignal | undefined;

        return new Promise<Response>((_, reject) => {
          signal?.addEventListener('abort', () => {
            reject(new DOMException('Aborted', 'AbortError'));
          });
        });
      }) as unknown as typeof fetch;
    });

    afterEach(() => {
      vi.useRealTimers();
      vi.restoreAllMocks();
      globalThis.fetch = originalFetch;
    });

    it('returns unavailable timeout response', async () => {
      const lookupPromise = lookupUrlhaus('https://example.com');
      await vi.advanceTimersByTimeAsync(5000);

      await expect(lookupPromise).resolves.toEqual({
        listed: false,
        unavailable: true,
        reason: 'urlhaus lookup timed out',
      });
    });
  });

  describe('error verbosity control', () => {
    it('returns minimal block response by default', async () => {
      const { ctx, invokeMock } = createContext({
        mode: 'allowlist',
        allowlist: ['docs.python.org'],
      });

      const result = await safeWebFetchTool.handler({ url: 'https://evil.example' }, ctx);

      expect(result).toEqual({
        error: 'URL blocked by policy',
        hostname: 'evil.example',
      });
      expect(invokeMock).not.toHaveBeenCalled();
    });

    it('returns detailed block response when verboseErrors=true', async () => {
      const { ctx, invokeMock } = createContext({
        mode: 'allowlist',
        allowlist: ['docs.python.org'],
        logging: {
          verboseErrors: true,
        },
      });

      const result = await safeWebFetchTool.handler({ url: 'https://evil.example' }, ctx);

      expect(result).toEqual({
        error: 'URL blocked by policy',
        hostname: 'evil.example',
        reason: 'not in allowlist',
      });
      expect(invokeMock).not.toHaveBeenCalled();
    });
  });
});
