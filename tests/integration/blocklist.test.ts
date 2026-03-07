/**
 * @file integration/blocklist.test.ts
 * @description Integration tests for blocklist mode with a real OpenClaw gateway.
 *
 * Blocklist mode is the inverse of allowlist mode:
 * - All domains are allowed by default
 * - Only explicitly blocklisted domains are blocked
 *
 * This mode is appropriate for:
 * - General-purpose agents that need broad web access
 * - Environments where you want to block specific known-bad domains
 * - Gradual rollout of URL restrictions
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
  maybeDescribe('integration: blocklist', () => {
    // Tests will be skipped
  });
}

/**
 * Blocklist Mode Integration Tests (Hook-Based)
 *
 * Tests verify that blocklist policy is correctly enforced in the
 * real gateway. The before_tool_call hook intercepts requests and
 * blocks those matching blocklist patterns.
 */
maybeDescribe('integration: blocklist (hook-based)', () => {
  let gateway: GatewayInstance;

  /**
   * Setup: Start an OpenClaw gateway with blocklist configuration.
   *
   * Configuration:
   * - mode: blocklist (all allowed except listed)
   * - blocklist: evil.com (exact), *.malware.org (wildcard)
   * - URLhaus disabled (to isolate blocklist testing)
   */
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

  // Placeholder for skip message
  maybeDescribe(`skipped: ${skipReason()}`, () => {
    // Placeholder for skip message
  });

  maybeDescribe('blocklist enforcement', () => {
    /**
     * Test: Non-blocklisted domain is allowed
     *
     * In blocklist mode, domains not matching any blocklist pattern
     * should be allowed through. This is the permissive default.
     */
    it('allows domains not in blocklist', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'https://example.com/');

      expect(result.blocked).toBe(false);
    });

    /**
     * Test: Exact blocklist match is blocked
     *
     * Domains exactly matching a blocklist entry are blocked.
     * The block response should indicate the blocklist policy.
     */
    it('blocks domains in blocklist', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'https://evil.com/payload');

      expect(result.blocked).toBe(true);
      expect(result.reason?.toLowerCase()).toContain('blocklist');
    });

    /**
     * Test: Wildcard blocklist match is blocked
     *
     * Domains matching wildcard blocklist patterns are blocked.
     * This is useful for blocking entire malicious infrastructure.
     */
    it('blocks wildcard matches in blocklist', async () => {
      const result = await callWebFetch(gateway.baseUrl, 'https://download.malware.org/virus.exe');

      expect(result.blocked).toBe(true);
      expect(result.reason?.toLowerCase()).toContain('blocklist');
    });
  });
});
