import { describe, expect, it } from 'vitest';
import { createTestContext, invokeTools } from '../harness';
import { scoringEnabledConfig } from '../fixtures/config';
import { suspiciousUrls } from '../fixtures/test-urls';

describe('e2e: suspicious scoring', () => {
  it('allows suspicious URL and emits warning log', async () => {
    const testContext = createTestContext(scoringEnabledConfig, {
      webFetchResult: { ok: true, source: 'native-web-fetch' },
    });

    const result = await invokeTools('safe_web_fetch', { url: suspiciousUrls[0] }, testContext);

    expect(result).toEqual({ ok: true, source: 'native-web-fetch' });
    expect(testContext.invokeMock).toHaveBeenCalledWith('web_fetch', {
      url: suspiciousUrls[0],
    });
    expect(testContext.logger.warn).toHaveBeenCalledWith('safe_web_fetch suspicious URL allowed', {
      hostname: 'suspicious.test',
      score: -4,
      scoreSources: [
        {
          score: -4,
          source: 'static:suspicious.test',
          reason: 'watchlist',
        },
      ],
    });
  });
});
