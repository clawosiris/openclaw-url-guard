/**
 * @file integration/error-handling.test.ts
 * @description Integration tests for error handling and response structure.
 *
 * These tests verify that:
 * 1. Block responses have a consistent, parseable structure
 * 2. Blocked requests don't crash or destabilize the gateway
 * 3. The gateway remains healthy after handling blocked requests
 *
 * Well-structured error responses are important because:
 * - Agents can programmatically detect and handle blocked URLs
 * - Operators can parse logs and metrics
 * - Users get clear feedback about why something was blocked
 *
 * Prerequisites:
 * - INTEGRATION_TESTS=true environment variable
 * - `openclaw` binary in PATH
 */

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { GatewayInstance } from './helpers/gateway';
import { startGateway } from './helpers/gateway';
import { callSafeWebFetch } from './helpers/client';
import { canRunRealGateway, maybeDescribe, skipReason } from './helpers/test-mode';

// Register skip placeholder when tests cannot run
if (!canRunRealGateway) {
  describe('integration: error handling', () => {
    it.skip(`skipped: ${skipReason()}`, () => {});
  });
}

/**
 * Error Handling Integration Tests
 *
 * Tests verify the structure and consistency of block responses,
 * as well as gateway stability after blocked requests.
 */
maybeDescribe('integration: error handling', () => {
  let gateway: GatewayInstance;

  /**
   * Setup: Start gateway with allowlist configuration.
   *
   * Using allowlist mode so we can easily test blocked responses
   * by requesting non-allowlisted domains.
   */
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

  /**
   * Test: Block response has consistent structure
   *
   * Agents and monitoring tools need to parse block responses.
   * The response should include:
   * - blocked: boolean (for programmatic detection)
   * - url: string (what was blocked)
   * - reason: string (why it was blocked)
   * - policy: string (optional, which policy matched)
   *
   * This structure allows agents to:
   * 1. Detect the block programmatically
   * 2. Log useful debugging information
   * 3. Potentially retry with different URLs
   */
  it('returns a structured block response shape', async () => {
    const blockedUrl = 'https://evil.com/payload';
    const result = await callSafeWebFetch(gateway.baseUrl, blockedUrl);

    // Required fields
    expect(result.blocked).toBe(true);
    expect(result.url).toBe(blockedUrl);
    expect(result.reason).toBeTruthy();

    // Optional but useful fields
    if (result.policy !== undefined) {
      expect(result.policy).toBe('allowlist');
    }
  });

  /**
   * Test: Gateway remains healthy after blocked request
   *
   * Critical stability test: A blocked request should not crash
   * or destabilize the gateway. Subsequent requests should work.
   *
   * This test:
   * 1. Makes a request that gets blocked
   * 2. Makes a subsequent request to an allowed domain
   * 3. Verifies the second request succeeds
   *
   * This catches issues like:
   * - Memory leaks on block
   * - Connection pool exhaustion
   * - State corruption
   */
  it('preserves gateway process health after a blocked request', async () => {
    const blockedUrl = 'https://evil.com/payload';

    // First: Make a request that gets blocked
    await callSafeWebFetch(gateway.baseUrl, blockedUrl);

    // Second: Make a request that should succeed
    const allowed = await callSafeWebFetch(gateway.baseUrl, 'https://example.com/page');

    // The allowed request should work normally
    expect(allowed.blocked).toBe(false);
  });
});
