import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { GatewayInstance } from './helpers/gateway';
import { startGateway } from './helpers/gateway';
import { callSafeWebFetch } from './helpers/client';
import { canRunRealGateway, maybeDescribe, skipReason } from './helpers/test-mode';

if (!canRunRealGateway) {
  describe('integration: error handling', () => {
    it.skip(`skipped: ${skipReason()}`, () => {});
  });
}

maybeDescribe('integration: error handling', () => {
  let gateway: GatewayInstance;

  beforeAll(async () => {
    gateway = await startGateway({
      mode: 'allowlist',
      allowlist: ['example.com'],
      logging: {
        enabled: true,
        logBlocked: true,
        verboseErrors: true,
      },
      threatFeeds: {
        urlhaus: false,
        mode: 'fail-open',
      },
    });
  });

  afterAll(async () => {
    await gateway.stop();
  });

  it('returns a structured block response shape', async () => {
    const blockedUrl = 'https://evil.com/payload';
    const result = await callSafeWebFetch(gateway.baseUrl, blockedUrl);

    expect(result.blocked).toBe(true);
    expect(result.url).toBe(blockedUrl);
    expect(result.reason).toBeTruthy();

    if (result.policy !== undefined) {
      expect(result.policy).toBe('allowlist');
    }
  });

  it('preserves gateway process health after a blocked request', async () => {
    const blockedUrl = 'https://evil.com/payload';

    await callSafeWebFetch(gateway.baseUrl, blockedUrl);

    const allowed = await callSafeWebFetch(gateway.baseUrl, 'https://example.com/page');
    expect(allowed.blocked).toBe(false);
  });
});
