import { afterAll, beforeAll, expect, it } from 'vitest';
import type { GatewayInstance } from './helpers/gateway';
import { startGateway } from './helpers/gateway';
import { callWebFetch } from './helpers/client';
import { canRunRealGateway, maybeDescribe, skipReason } from './helpers/test-mode';

if (!canRunRealGateway) {
  maybeDescribe('integration: allowlist', () => {
    // Tests will be skipped
  });
}

maybeDescribe('integration: allowlist (hook-based)', () => {
  let gateway: GatewayInstance;

  beforeAll(async () => {
    gateway = await startGateway({
      mode: 'allowlist',
      allowlist: ['example.com', 'httpbin.org'],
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

  maybeDescribe('allowlist enforcement', () => {
    it('allows a domain explicitly in allowlist', async () => {
      // Call web_fetch directly - hook should allow it
      const result = await callWebFetch(gateway.baseUrl, 'https://example.com/');

      expect(result.blocked).toBe(false);
    });

    it('blocks a domain missing from allowlist', async () => {
      // Call web_fetch for a blocked domain - hook should block it
      const result = await callWebFetch(gateway.baseUrl, 'https://evil.com/payload');

      expect(result.blocked).toBe(true);
      expect(result.reason?.toLowerCase()).toContain('allowlist');
    });

    it('blocks private IP addresses', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'http://127.0.0.1:8080/admin');

      expect(result.blocked).toBe(true);
      expect(result.reason?.toLowerCase()).toMatch(/private|internal/);
    });
  });
});

maybeDescribe('integration: allowlist wildcard (hook-based)', () => {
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

  maybeDescribe('wildcard patterns', () => {
    it('allows wildcard subdomain', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'https://api.example.com/data');

      expect(result.blocked).toBe(false);
    });

    it('blocks bare domain when only wildcard is configured', async () => {
      // *.example.com does NOT match example.com
      const result = await callWebFetch(gateway.baseUrl, 'https://example.com/data');

      expect(result.blocked).toBe(true);
      expect(result.reason?.toLowerCase()).toContain('allowlist');
    });
  });
});
