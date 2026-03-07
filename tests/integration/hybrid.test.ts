/**
 * @file integration/hybrid.test.ts
 * @description Integration tests for hybrid mode with a real OpenClaw gateway.
 *
 * Hybrid mode combines allowlist and blocklist:
 * 1. URL must match the allowlist (or it's blocked)
 * 2. URL must NOT match the blocklist (blocklist overrides allowlist)
 *
 * Use case: Allow a broad category (e.g., *.company.com) but explicitly
 * block specific problematic subdomains within that category.
 *
 * Policy evaluation order:
 * 1. Check blocklist first → if match, BLOCKED
 * 2. Check allowlist → if no match, BLOCKED
 * 3. If passes both → ALLOWED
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
  describe('integration: hybrid', () => {
    it.skip(`skipped: ${skipReason()}`, () => {});
  });
}

/**
 * Hybrid Mode Integration Tests
 *
 * Tests verify the combination of allowlist and blocklist policy.
 */
maybeDescribe('integration: hybrid', () => {
  let gateway: GatewayInstance;

  /**
   * Setup: Start an OpenClaw gateway with hybrid configuration.
   *
   * Configuration:
   * - mode: allowlist (but with blocklist entries too = hybrid)
   * - allowlist: *.example.com (all subdomains)
   * - blocklist: blocked.example.com (one specific subdomain)
   *
   * Expected behavior:
   * - api.example.com → ALLOWED (in allowlist, not in blocklist)
   * - blocked.example.com → BLOCKED (blocklist overrides allowlist)
   * - outside.com → BLOCKED (not in allowlist)
   */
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

  /**
   * Test: URL in allowlist and NOT in blocklist → ALLOWED
   *
   * Standard case: domain passes both checks.
   */
  it('allows domain in allowlist and not in blocklist', async () => {
    const result = await callSafeWebFetch(gateway.baseUrl, 'https://api.example.com/data');

    expect(result.blocked).toBe(false);
  });

  /**
   * Test: URL in BOTH allowlist AND blocklist → BLOCKED
   *
   * Blocklist takes precedence. This allows fine-grained blocking
   * within a broadly-allowed category.
   *
   * Example: Allow all company subdomains except the one hosting
   * a compromised service.
   */
  it('blocks domain present in blocklist', async () => {
    const result = await callSafeWebFetch(gateway.baseUrl, 'https://blocked.example.com/data');

    expect(result.blocked).toBe(true);
    expect(result.reason?.toLowerCase()).toContain('blocklist');
  });

  /**
   * Test: URL NOT in allowlist → BLOCKED
   *
   * Even without matching the blocklist, URLs must still pass
   * the allowlist check.
   */
  it('blocks domain missing from allowlist', async () => {
    const result = await callSafeWebFetch(gateway.baseUrl, 'https://outside.com/page');

    expect(result.blocked).toBe(true);
    expect(result.reason?.toLowerCase()).toContain('allowlist');
  });
});
