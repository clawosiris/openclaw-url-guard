import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { GatewayInstance } from './helpers/gateway';
import { startGateway } from './helpers/gateway';
import { callSafeWebFetch } from './helpers/client';
import { canRunRealGateway, maybeDescribe, skipReason } from './helpers/test-mode';

if (!canRunRealGateway) {
  describe('integration: blocklist', () => {
    it.skip(`skipped: ${skipReason()}`, () => {});
  });
}

maybeDescribe('integration: blocklist', () => {
  let gateway: GatewayInstance;

  beforeAll(async () => {
    gateway = await startGateway({
      mode: 'blocklist',
      blocklist: ['evil.com', '*.malware.org'],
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

  it('blocks listed domain', async () => {
    const result = await callSafeWebFetch(gateway.baseUrl, 'https://evil.com/exploit');

    expect(result.blocked).toBe(true);
    expect(result.reason?.toLowerCase()).toContain('blocklist');
  });

  it('allows unlisted domain in blocklist mode', async () => {
    const result = await callSafeWebFetch(gateway.baseUrl, 'https://safe.com/page');

    expect(result.blocked).toBe(false);
  });
});
