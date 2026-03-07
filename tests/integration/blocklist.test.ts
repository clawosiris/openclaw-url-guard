import { afterAll, beforeAll, expect, it } from 'vitest';
import type { GatewayInstance } from './helpers/gateway';
import { startGateway } from './helpers/gateway';
import { callWebFetch } from './helpers/client';
import { canRunRealGateway, maybeDescribe, skipReason } from './helpers/test-mode';

if (!canRunRealGateway) {
  maybeDescribe('integration: blocklist', () => {
    // Tests will be skipped
  });
}

maybeDescribe('integration: blocklist (hook-based)', () => {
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

  maybeDescribe(`skipped: ${skipReason()}`, () => {
    // Placeholder for skip message
  });

  maybeDescribe('blocklist enforcement', () => {
    it('allows domains not in blocklist', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'https://example.com/');

      expect(result.blocked).toBe(false);
    });

    it('blocks domains in blocklist', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'https://evil.com/payload');

      expect(result.blocked).toBe(true);
      expect(result.reason?.toLowerCase()).toContain('blocklist');
    });

    it('blocks wildcard matches in blocklist', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'https://download.malware.org/virus.exe');

      expect(result.blocked).toBe(true);
      expect(result.reason?.toLowerCase()).toContain('blocklist');
    });
  });
});
