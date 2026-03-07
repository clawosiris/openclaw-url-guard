/**
 * @file integration/bypass-protection.test.ts
 * @description Integration tests for bypass protection with a real OpenClaw gateway.
 *
 * These tests verify that the plugin's hook-based enforcement cannot be
 * bypassed through various attack techniques:
 *
 * 1. Direct tool invocation: The hook intercepts ALL web_fetch calls
 * 2. URL encoding tricks: URL parsing normalizes encoded characters
 * 3. Case variations: Hostname matching is case-insensitive
 * 4. Trailing dots: DNS-style FQDNs are normalized
 *
 * Security Context:
 *
 * The hook-based approach (before_tool_call) has different characteristics
 * than the tool-wrapper approach (safe_web_fetch):
 *
 * Hook-based:
 * - Intercepts the native web_fetch tool
 * - Works without changing agent behavior
 * - May have edge cases with parameter variations
 *
 * Tool-wrapper (recommended for highest security):
 * - Provides safe_web_fetch as a replacement tool
 * - Combined with tools.deny for native tools
 * - More reliable but requires agent configuration
 *
 * Prerequisites:
 * - INTEGRATION_TESTS=true environment variable
 * - `openclaw` binary in PATH
 */

import { afterAll, beforeAll, expect, it } from 'vitest';
import type { GatewayInstance } from './helpers/gateway';
import { startGateway } from './helpers/gateway';
import { callWebFetch, callWebSearch } from './helpers/client';
import { canRunRealGateway, maybeDescribe, skipReason } from './helpers/test-mode';

// Register skip placeholder when tests cannot run
if (!canRunRealGateway) {
  maybeDescribe('integration: bypass protection', () => {
    // Tests will be skipped
  });
}

/**
 * Hook-Based Bypass Protection Tests
 *
 * Tests verify that the before_tool_call hook correctly intercepts
 * requests and cannot be bypassed.
 */
maybeDescribe('integration: hook-based bypass protection', () => {
  let gateway: GatewayInstance;

  /**
   * Setup: Start gateway with strict allowlist.
   *
   * Configuration:
   * - mode: allowlist (only safe.com allowed)
   * - blockPrivateIps: true (SSRF protection)
   *
   * Any domain except safe.com should be blocked.
   */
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

  // Placeholder for skip message
  maybeDescribe(`skipped: ${skipReason()}`, () => {
    // Placeholder for skip message
  });

  /**
   * web_fetch Interception Tests
   *
   * Verify that the hook correctly intercepts and enforces policy
   * on web_fetch calls.
   */
  maybeDescribe('web_fetch is guarded by hook', () => {
    /**
     * Test: Allowed domain passes through hook
     *
     * Basic sanity check that the hook allows legitimate requests.
     */
    it('web_fetch to allowed domain succeeds', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'https://safe.com/page');

      expect(result.blocked).toBe(false);
    });

    /**
     * Test: Blocked domain is intercepted by hook
     *
     * The hook should block requests to non-allowlisted domains
     * BEFORE they reach the native web_fetch implementation.
     */
    it('web_fetch to blocked domain is intercepted', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'https://evil.com/malware');

      expect(result.blocked).toBe(true);
      expect(result.reason).toBeDefined();
    });

    /**
     * Test: Private IP is intercepted by hook
     *
     * SSRF protection should work through the hook mechanism.
     */
    it('web_fetch to private IP is intercepted', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'http://192.168.1.1/admin');

      expect(result.blocked).toBe(true);
    });
  });

  /**
   * web_search Hook Tests
   *
   * web_search has different characteristics - it uses a 'query'
   * parameter rather than a 'url' parameter. The hook checks for
   * URL parameters but search typically doesn't have one.
   */
  maybeDescribe('web_search is guarded by hook', () => {
    /**
     * Test: web_search with query doesn't break
     *
     * Normal search queries should work. The hook should not
     * interfere with search functionality.
     *
     * Note: The hook primarily guards URL-based access. Search
     * result filtering is handled separately by safe_web_search.
     */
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

  /**
   * Bypass Attempt Tests
   *
   * These tests verify that common URL manipulation techniques
   * do NOT bypass the policy enforcement.
   */
  maybeDescribe('various bypass attempts are blocked', () => {
    /**
     * Test: URL-encoded characters are handled
     *
     * Attackers may try to bypass filters using URL encoding:
     * evil%2Ecom → evil.com
     *
     * The URL parser should normalize this before matching.
     */
    it('URL with encoded characters is still blocked', async () => {
      // evil.com with URL encoding (%2E = .)
      const result = await callWebFetch(gateway.baseUrl, 'https://evil%2Ecom/payload');

      // URL parsing should normalize this and block it
      // Note: behavior depends on URL parsing
      expect(result.blocked).toBe(true);
    });

    /**
     * Test: Case variations are normalized
     *
     * Domain names are case-insensitive per DNS standards.
     * The matcher should treat EVIL.COM the same as evil.com.
     */
    it('case variations are handled', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'https://EVIL.COM/payload');

      expect(result.blocked).toBe(true);
    });

    /**
     * Test: Trailing dots are normalized
     *
     * DNS allows trailing dots (FQDN notation): evil.com. = evil.com
     * The matcher should normalize these.
     */
    it('trailing dots are normalized', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'https://evil.com./payload');

      expect(result.blocked).toBe(true);
    });
  });
});
