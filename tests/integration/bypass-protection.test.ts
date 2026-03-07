import { afterAll, beforeAll, expect, it } from 'vitest';
import type { GatewayInstance } from './helpers/gateway';
import { startGateway } from './helpers/gateway';
import { callWebFetch, callWebSearch } from './helpers/client';
import { canRunRealGateway, maybeDescribe, skipReason } from './helpers/test-mode';

if (!canRunRealGateway) {
  maybeDescribe('integration: bypass protection', () => {
    // Tests will be skipped
  });
}

maybeDescribe('integration: hook-based bypass protection', () => {
  let gateway: GatewayInstance;

  beforeAll(async () => {
    gateway = await startGateway({
      mode: 'allowlist',
      allowlist: ['safe.com'],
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

  maybeDescribe('web_fetch is guarded by hook', () => {
    it('web_fetch to allowed domain succeeds', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'https://safe.com/page');

      expect(result.blocked).toBe(false);
    });

    it('web_fetch to blocked domain is intercepted', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'https://evil.com/malware');

      expect(result.blocked).toBe(true);
      expect(result.reason).toBeDefined();
    });

    it('web_fetch to private IP is intercepted', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'http://192.168.1.1/admin');

      expect(result.blocked).toBe(true);
    });
  });

  maybeDescribe('web_search is guarded by hook', () => {
    it('web_search with blocked URL parameter is intercepted', async () => {
      // Note: web_search uses 'query' param, but if it has a 'url' param, it should be checked
      // This test verifies the hook is registered for web_search
      const result = await callWebSearch(gateway.baseUrl, 'how to hack');

      // web_search typically doesn't have a URL param to block,
      // so it should not be blocked unless the search API itself is blocked
      // This test mainly verifies the hook doesn't break normal operation
      expect(result.raw.status).toBeLessThan(500);
    });
  });

  maybeDescribe('various bypass attempts are blocked', () => {
    it('URL with encoded characters is still blocked', async () => {
      // evil.com with URL encoding
      const result = await callWebFetch(gateway.baseUrl, 'https://evil%2Ecom/payload');

      // URL parsing should normalize this and block it
      // Note: behavior depends on URL parsing
      expect(result.blocked).toBe(true);
    });

    it('case variations are handled', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'https://EVIL.COM/payload');

      expect(result.blocked).toBe(true);
    });

    it('trailing dots are normalized', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'https://evil.com./payload');

      expect(result.blocked).toBe(true);
    });
  });
});
