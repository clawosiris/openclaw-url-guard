import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { GatewayInstance } from './helpers/gateway';
import { startGateway } from './helpers/gateway';
import { callSafeWebFetch } from './helpers/client';
import { canRunRealGateway, maybeDescribe, skipReason } from './helpers/test-mode';

if (!canRunRealGateway) {
  describe('integration: allowlist', () => {
    it.skip(`skipped: ${skipReason()}`, () => {});
  });
}

maybeDescribe('integration: allowlist', () => {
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

  it('allows a domain explicitly in allowlist', async () => {
    const result = await callSafeWebFetch(gateway.baseUrl, 'https://example.com/page');

    expect(result.blocked).toBe(false);
    expect(result.raw.status).toBeLessThan(500);
  });

  it('blocks a domain missing from allowlist', async () => {
    const result = await callSafeWebFetch(gateway.baseUrl, 'https://evil.com/payload');

    expect(result.blocked).toBe(true);
    expect(result.reason?.toLowerCase()).toContain('allowlist');
    expect(result.policy ?? 'allowlist').toBe('allowlist');
  });
});

maybeDescribe('integration: allowlist wildcard', () => {
  let gateway: GatewayInstance;

  beforeAll(async () => {
    gateway = await startGateway({
      mode: 'allowlist',
      allowlist: ['*.example.com'],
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

  it('allows wildcard subdomain', async () => {
    const result = await callSafeWebFetch(gateway.baseUrl, 'https://api.example.com/data');

    expect(result.blocked).toBe(false);
  });

  it('blocks bare domain when only wildcard is configured', async () => {
    const result = await callSafeWebFetch(gateway.baseUrl, 'https://example.com/data');

    expect(result.blocked).toBe(true);
    expect(result.reason?.toLowerCase()).toContain('allowlist');
  });
});
