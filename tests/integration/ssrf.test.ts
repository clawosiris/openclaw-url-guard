/**
 * @file integration/ssrf.test.ts
 * @description Integration tests for SSRF protection with a real OpenClaw gateway.
 *
 * Server-Side Request Forgery (SSRF) attacks trick the server into making
 * requests to internal resources. These tests verify that SSRF protection
 * works correctly in the real gateway environment.
 *
 * Private IP ranges blocked:
 * - 127.0.0.0/8: Localhost
 * - 10.0.0.0/8: Class A private
 * - 172.16.0.0/12: Class B private
 * - 192.168.0.0/16: Class C private
 * - 169.254.0.0/16: Link-local (includes cloud metadata 169.254.169.254)
 * - ::1: IPv6 localhost
 * - fc00::/7: IPv6 unique local addresses
 * - fe80::/10: IPv6 link-local addresses
 *
 * Prerequisites:
 * - INTEGRATION_TESTS=true environment variable
 * - `openclaw` binary in PATH
 */

import { afterAll, beforeAll, expect, it } from 'vitest';
import type { GatewayInstance } from './helpers/gateway';
import { startGateway } from './helpers/gateway';
import { callWebFetch } from './helpers/client';
import { canRunRealGateway, maybeDescribe, skipReason } from './helpers/test-mode';

// Register skip placeholder when tests cannot run
if (!canRunRealGateway) {
  maybeDescribe('integration: SSRF protection', () => {
    // Tests will be skipped
  });
}

/**
 * SSRF Protection Integration Tests (Hook-Based)
 *
 * Tests verify that the plugin blocks requests to private/internal
 * IP addresses when running in the real gateway.
 */
maybeDescribe('integration: SSRF protection (hook-based)', () => {
  let gateway: GatewayInstance;

  /**
   * Setup: Start gateway with SSRF protection enabled.
   *
   * Configuration:
   * - mode: blocklist (permissive, but with SSRF protection)
   * - blocklist: empty (relying entirely on blockPrivateIps)
   * - blockPrivateIps: true (enable SSRF protection)
   */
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

  // Placeholder for skip message
  maybeDescribe(`skipped: ${skipReason()}`, () => {
    // Placeholder for skip message
  });

  /**
   * Private IP Blocking Tests
   *
   * Each test targets a different private IP range that could be
   * exploited in SSRF attacks.
   */
  maybeDescribe('private IP blocking', () => {
    /**
     * Test: Block localhost (127.0.0.1)
     *
     * Localhost is the most common SSRF target. Attackers use it to
     * access internal admin panels, debug endpoints, etc.
     */
    it('blocks localhost (127.0.0.1)', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'http://127.0.0.1/admin');

      expect(result.blocked).toBe(true);
      expect(result.reason?.toLowerCase()).toMatch(/private|internal/);
    });

    /**
     * Test: Block 10.x.x.x range (Class A private)
     *
     * The 10.0.0.0/8 range is used for large private networks.
     * Cloud providers often use this range for internal services.
     */
    it('blocks 10.x.x.x range', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'http://10.0.0.1/internal');

      expect(result.blocked).toBe(true);
    });

    /**
     * Test: Block 192.168.x.x range (Class C private)
     *
     * Common in home and small office networks. An agent running
     * on a user's machine could access their router config.
     */
    it('blocks 192.168.x.x range', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'http://192.168.1.1/router');

      expect(result.blocked).toBe(true);
    });

    /**
     * Test: Block 172.16-31.x.x range (Class B private)
     *
     * The 172.16.0.0/12 range is less commonly targeted but still
     * represents internal infrastructure.
     */
    it('blocks 172.16-31.x.x range', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'http://172.16.0.1/internal');

      expect(result.blocked).toBe(true);
    });

    /**
     * Test: Block IPv6 localhost (::1)
     *
     * IPv6 localhost can be used to bypass IPv4-only SSRF protections.
     * The plugin blocks both IPv4 and IPv6 localhost.
     */
    it('blocks IPv6 localhost (::1)', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'http://[::1]/admin');

      expect(result.blocked).toBe(true);
    });
  });
});
