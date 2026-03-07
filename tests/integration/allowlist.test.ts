/**
 * @file integration/allowlist.test.ts
 * @description Integration tests for allowlist mode with a real OpenClaw gateway.
 *
 * These tests verify that the plugin correctly enforces allowlist policy
 * when loaded into an actual OpenClaw gateway instance. Unlike unit tests,
 * these tests:
 *
 * 1. Spawn a real OpenClaw gateway process
 * 2. Configure it with the url-guard plugin
 * 3. Send actual HTTP requests to test tool calls
 * 4. Verify blocking behavior matches expectations
 *
 * Prerequisites:
 * - INTEGRATION_TESTS=true environment variable
 * - `openclaw` binary in PATH
 *
 * These tests are skipped in normal test runs to avoid slow gateway startup.
 */

import { afterAll, beforeAll, expect, it } from 'vitest';
import type { GatewayInstance } from './helpers/gateway';
import { startGateway } from './helpers/gateway';
import { callWebFetch } from './helpers/client';
import { canRunRealGateway, maybeDescribe, skipReason } from './helpers/test-mode';

// Register skip placeholder when tests cannot run
if (!canRunRealGateway) {
  maybeDescribe('integration: allowlist', () => {
    // Tests will be skipped
  });
}

/**
 * Allowlist Mode Integration Tests (Hook-Based)
 *
 * Tests use the before_tool_call hook to intercept web_fetch requests.
 * This is the primary enforcement mechanism for the plugin.
 */
maybeDescribe('integration: allowlist (hook-based)', () => {
  let gateway: GatewayInstance;

  /**
   * Setup: Start an OpenClaw gateway with allowlist configuration.
   *
   * Configuration:
   * - mode: allowlist (only listed domains are allowed)
   * - allowlist: example.com, httpbin.org
   * - URLhaus disabled (to isolate allowlist testing)
   */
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

  /**
   * Cleanup: Stop the gateway and clean up temp files.
   */
  afterAll(async () => {
    await gateway.stop();
  });

  // Placeholder for skip message
  maybeDescribe(`skipped: ${skipReason()}`, () => {
    // Placeholder for skip message
  });

  maybeDescribe('allowlist enforcement', () => {
    /**
     * Test: Explicitly allowlisted domain is allowed
     *
     * When a domain is in the allowlist, requests to it should succeed.
     * The hook should pass the request through to the native web_fetch.
     */
    it('allows a domain explicitly in allowlist', async () => {
      // Call web_fetch directly - hook should allow it
      const result = await callWebFetch(gateway.baseUrl, 'https://example.com/');

      expect(result.blocked).toBe(false);
    });

    /**
     * Test: Non-allowlisted domain is blocked
     *
     * Any domain NOT in the allowlist should be rejected.
     * The block response should indicate the allowlist policy.
     */
    it('blocks a domain missing from allowlist', async () => {
      // Call web_fetch for a blocked domain - hook should block it
      const result = await callWebFetch(gateway.baseUrl, 'https://evil.com/payload');

      expect(result.blocked).toBe(true);
      expect(result.reason?.toLowerCase()).toContain('allowlist');
    });

    /**
     * Test: Private IP addresses are blocked (SSRF protection)
     *
     * Even if blockPrivateIps wasn't explicitly set, the default is true.
     * This test verifies SSRF protection is active in the real gateway.
     */
    it('blocks private IP addresses', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'http://127.0.0.1:8080/admin');

      expect(result.blocked).toBe(true);
      expect(result.reason?.toLowerCase()).toMatch(/private|internal/);
    });
  });
});

/**
 * Wildcard Pattern Integration Tests
 *
 * Tests verify that wildcard patterns (*.domain.com) work correctly
 * in the real gateway.
 */
maybeDescribe('integration: allowlist wildcard (hook-based)', () => {
  let gateway: GatewayInstance;

  /**
   * Setup: Gateway with wildcard-only allowlist.
   *
   * IMPORTANT: *.example.com does NOT match example.com (bare domain).
   * This is intentional to allow precise control.
   */
  beforeAll(async () => {
    gateway = await startGateway({
      mode: 'allowlist',
      allowlist: ['*.example.com'], // Only subdomains, not bare domain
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
    /**
     * Test: Wildcard allows subdomains
     *
     * api.example.com matches *.example.com
     */
    it('allows wildcard subdomain', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'https://api.example.com/data');

      expect(result.blocked).toBe(false);
    });

    /**
     * Test: Bare domain blocked when only wildcard configured
     *
     * example.com does NOT match *.example.com
     * If you want both, add both: ['example.com', '*.example.com']
     */
    it('blocks bare domain when only wildcard is configured', async () => {
      // *.example.com does NOT match example.com
      const result = await callWebFetch(gateway.baseUrl, 'https://example.com/data');

      expect(result.blocked).toBe(true);
      expect(result.reason?.toLowerCase()).toContain('allowlist');
    });
  });
});
