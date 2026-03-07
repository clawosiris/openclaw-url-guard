/**
 * @file integration/urlhaus.test.ts
 * @description Integration tests for URLhaus threat feed with a real OpenClaw gateway.
 *
 * URLhaus is a community-driven project tracking malware distribution URLs.
 * These tests verify that the plugin correctly blocks URLs listed in
 * the URLhaus feed.
 *
 * Test Strategy: Fixture-Based Testing
 *
 * To ensure deterministic test results, we use a local fixture file
 * instead of querying the live URLhaus API. This approach:
 *
 * 1. Ensures consistent results regardless of network conditions
 * 2. Avoids hitting URLhaus rate limits in CI
 * 3. Allows testing specific scenarios (e.g., known-bad URLs)
 *
 * The fixture file (urlhaus-sample.csv) contains a subset of URLs
 * in URLhaus CSV format for testing.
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
  describe('integration: urlhaus fixture', () => {
    it.skip(`skipped: ${skipReason()}`, () => {});
  });
}

/**
 * URLhaus Fixture Integration Tests
 *
 * Tests use a local fixture file to provide deterministic URLhaus
 * lookup results in the test environment.
 */
maybeDescribe('integration: urlhaus fixture', () => {
  let gateway: GatewayInstance;

  /**
   * Setup: Start gateway with URLhaus enabled using fixture file.
   *
   * Configuration:
   * - threatFeeds.urlhaus: true (enable URLhaus integration)
   * - URLHAUS_FIXTURE_FILE env var points to test fixture
   *
   * The fixture file contains entries like:
   * - http://malicious-download.example/payload → listed as malware
   * - (other test URLs as needed)
   */
  beforeAll(async () => {
    // Set fixture file path (plugin reads this env var)
    process.env.URLHAUS_FIXTURE_FILE =
      process.env.URLHAUS_FIXTURE_FILE ?? 'tests/integration/fixtures/urlhaus-sample.csv';

    gateway = await startGateway({
      mode: 'blocklist',
      blocklist: [],
      allowlist: [],
      threatFeeds: {
        urlhaus: true, // Enable URLhaus integration
        mode: 'fail-open', // Don't block if fixture file is missing
      },
      logging: {
        enabled: true,
        logBlocked: true,
        verboseErrors: true,
      },
    });
  });

  /**
   * Cleanup: Stop gateway and clear fixture env var.
   */
  afterAll(async () => {
    await gateway.stop();
    delete process.env.URLHAUS_FIXTURE_FILE;
  });

  /**
   * Test: Block URL listed in URLhaus fixture
   *
   * The fixture file contains entries for known-bad URLs.
   * These should be blocked even if they pass local policy.
   *
   * The block reason should indicate URLhaus as the source.
   */
  it('blocks URL listed in fixture feed', async () => {
    const result = await callSafeWebFetch(
      gateway.baseUrl,
      'http://malicious-download.example/payload'
    );

    expect(result.blocked).toBe(true);
    expect(result.reason?.toLowerCase()).toContain('urlhaus');
  });

  /**
   * Test: Allow URL not in URLhaus fixture
   *
   * URLs not present in the fixture should be allowed (assuming
   * they pass local policy checks).
   *
   * This verifies that the fixture-based lookup returns clean
   * results for unknown URLs.
   */
  it('allows clean URL not present in fixture feed', async () => {
    const result = await callSafeWebFetch(gateway.baseUrl, 'https://clean-example.com/safe');

    expect(result.blocked).toBe(false);
  });
});
