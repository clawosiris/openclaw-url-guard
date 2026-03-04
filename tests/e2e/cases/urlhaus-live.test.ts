import { describe, expect, it } from 'vitest';
import { createTestContext, invokeTools } from '../harness';
import type { UrlGuardConfig } from '../../../src/types';

const runNetworkTests = process.env.E2E_NETWORK_TESTS === 'true';

const maybeIt = runNetworkTests ? it : it.skip;

describe('e2e: urlhaus live', () => {
  maybeIt('calls real URLhaus API when enabled and allows a clean URL', async () => {
    const config: UrlGuardConfig = {
      mode: 'blocklist',
      blocklist: [],
      threatFeeds: {
        urlhaus: true,
        mode: 'fail-open',
      },
      scoring: {
        enabled: false,
      },
    };

    const testContext = createTestContext(config, {
      webFetchResult: { ok: true, source: 'native-web-fetch' },
    });

    const url = 'https://www.example.com/';
    const result = await invokeTools('safe_web_fetch', { url }, testContext);

    expect(result).toEqual({ ok: true, source: 'native-web-fetch' });
    expect(testContext.invokeMock).toHaveBeenCalledWith('web_fetch', { url });
  });
});
