import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createTestContext, invokeTools } from '../harness';
import { scoringEnabledConfig } from '../fixtures/config';
import { trustedUrls } from '../fixtures/test-urls';

describe('e2e: trusted score bypass', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    globalThis.fetch = vi.fn() as unknown as typeof fetch;
  });

  afterEach(() => {
    vi.restoreAllMocks();
    globalThis.fetch = originalFetch;
  });

  it('skips URLhaus for trusted URLs and forwards to native web_fetch', async () => {
    const testContext = createTestContext(scoringEnabledConfig, {
      webFetchResult: { ok: true, source: 'native-web-fetch' },
    });

    const result = await invokeTools('safe_web_fetch', { url: trustedUrls[0] }, testContext);

    expect(result).toEqual({ ok: true, source: 'native-web-fetch' });
    expect(vi.mocked(globalThis.fetch)).not.toHaveBeenCalled();
    expect(testContext.invokeMock).toHaveBeenCalledWith('web_fetch', {
      url: trustedUrls[0],
    });
  });
});
