import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { GatewayInstance } from './helpers/gateway';
import { startGateway } from './helpers/gateway';
import { callSafeWebFetch } from './helpers/client';
import { canRunRealGateway, maybeDescribe, skipReason } from './helpers/test-mode';

if (!canRunRealGateway) {
  describe('integration: hybrid', () => {
    it.skip(`skipped: ${skipReason()}`, () => {});
  });
}

maybeDescribe('integration: hybrid', () => {
  let gateway: GatewayInstance;

  beforeAll(async () => {
    gateway = await startGateway({
      mode: 'allowlist',
      allowlist: ['*.example.com'],
      blocklist: ['blocked.example.com'],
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

  it('allows domain in allowlist and not in blocklist', async () => {
    const result = await callSafeWebFetch(gateway.baseUrl, 'https://api.example.com/data');

    expect(result.blocked).toBe(false);
  });

  it('blocks domain present in blocklist', async () => {
    const result = await callSafeWebFetch(gateway.baseUrl, 'https://blocked.example.com/data');

    expect(result.blocked).toBe(true);
    expect(result.reason?.toLowerCase()).toContain('blocklist');
  });

  it('blocks domain missing from allowlist', async () => {
    const result = await callSafeWebFetch(gateway.baseUrl, 'https://outside.com/page');

    expect(result.blocked).toBe(true);
    expect(result.reason?.toLowerCase()).toContain('allowlist');
  });
});
