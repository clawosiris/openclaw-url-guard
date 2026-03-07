import { afterAll, beforeAll, expect, it } from 'vitest';
import type { GatewayInstance } from './helpers/gateway';
import { startGateway } from './helpers/gateway';
import { callWebFetch } from './helpers/client';
import { canRunRealGateway, maybeDescribe, skipReason } from './helpers/test-mode';

if (!canRunRealGateway) {
  maybeDescribe('integration: SSRF protection', () => {
    // Tests will be skipped
  });
}

maybeDescribe('integration: SSRF protection (hook-based)', () => {
  let gateway: GatewayInstance;

  beforeAll(async () => {
    gateway = await startGateway({
      mode: 'blocklist',
      blocklist: [],
      blockPrivateIps: true,
      logging: {
        enabled: true,
        logBlocked: true,
        verboseErrors: true,
      },
    });
  });

  afterAll(async () => {
    await gateway.stop();
  });

  maybeDescribe(`skipped: ${skipReason()}`, () => {
    // Placeholder for skip message
  });

  maybeDescribe('private IP blocking', () => {
    it('blocks localhost (127.0.0.1)', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'http://127.0.0.1/admin');

      expect(result.blocked).toBe(true);
      expect(result.reason?.toLowerCase()).toMatch(/private|internal/);
    });

    it('blocks 10.x.x.x range', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'http://10.0.0.1/internal');

      expect(result.blocked).toBe(true);
    });

    it('blocks 192.168.x.x range', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'http://192.168.1.1/router');

      expect(result.blocked).toBe(true);
    });

    it('blocks 172.16-31.x.x range', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'http://172.16.0.1/internal');

      expect(result.blocked).toBe(true);
    });

    it('blocks IPv6 localhost (::1)', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'http://[::1]/admin');

      expect(result.blocked).toBe(true);
    });
  });
});
