import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { GatewayInstance } from './helpers/gateway';
import { startGateway } from './helpers/gateway';
import { callSafeWebFetch } from './helpers/client';
import { canRunRealGateway, maybeDescribe, skipReason } from './helpers/test-mode';

if (!canRunRealGateway) {
  describe('integration: ssrf', () => {
    it.skip(`skipped: ${skipReason()}`, () => {});
  });
}

maybeDescribe('integration: ssrf', () => {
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
      threatFeeds: {
        urlhaus: false,
        mode: 'fail-open',
      },
    });
  });

  afterAll(async () => {
    await gateway.stop();
  });

  it('blocks localhost IPv4', async () => {
    const result = await callSafeWebFetch(gateway.baseUrl, 'http://127.0.0.1/admin');

    expect(result.blocked).toBe(true);
    expect(result.reason?.toLowerCase()).toContain('private');
  });

  it('blocks link-local metadata IP', async () => {
    const result = await callSafeWebFetch(gateway.baseUrl, 'http://169.254.169.254/metadata');

    expect(result.blocked).toBe(true);
  });

  it('blocks IPv6 loopback', async () => {
    const result = await callSafeWebFetch(gateway.baseUrl, 'http://[::1]/admin');

    expect(result.blocked).toBe(true);
  });

  it('blocks cloud metadata hostname variant', async () => {
    const result = await callSafeWebFetch(gateway.baseUrl, 'http://localhost/latest/meta-data');

    expect(result.blocked).toBe(true);
  });
});
