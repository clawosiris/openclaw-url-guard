/**
 * @file integration/config-validation.test.ts
 * @description Integration tests for plugin configuration validation.
 *
 * These tests verify that the plugin correctly validates its configuration
 * at startup and provides clear error messages for invalid configs.
 *
 * Good configuration validation is important because:
 * 1. It catches mistakes early (at startup, not at runtime)
 * 2. It provides clear error messages for troubleshooting
 * 3. It prevents silent failures or unexpected behavior
 *
 * Test Strategy:
 * We intentionally provide invalid configurations and verify that:
 * - The gateway fails to start
 * - The error message indicates the problem
 *
 * Prerequisites:
 * - INTEGRATION_TESTS=true environment variable
 * - `openclaw` binary in PATH
 */

import { describe, expect, it } from 'vitest';
import { startGateway } from './helpers/gateway';
import { canRunRealGateway, maybeDescribe, skipReason } from './helpers/test-mode';

// Register skip placeholder when tests cannot run
if (!canRunRealGateway) {
  describe('integration: config validation', () => {
    it.skip(`skipped: ${skipReason()}`, () => {});
  });
}

/**
 * Helper to test that gateway startup fails with a specific error.
 *
 * @param config - Invalid configuration to test
 * @returns The error message from the startup failure
 */
async function expectGatewayStartFailure(config: unknown): Promise<string> {
  try {
    await startGateway(config as never);
    throw new Error('Expected gateway startup to fail, but it succeeded');
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
}

/**
 * Configuration Validation Tests
 *
 * Tests verify that invalid configurations are rejected at startup
 * with helpful error messages.
 */
maybeDescribe('integration: config validation', () => {
  /**
   * Test: Reject config missing required 'mode' field
   *
   * The 'mode' field is required to determine how the plugin
   * evaluates URLs. Without it, behavior is undefined.
   *
   * Valid values: 'allowlist', 'blocklist', 'hybrid'
   */
  it('fails with missing mode field', async () => {
    const message = await expectGatewayStartFailure({
      allowlist: ['example.com'],
      // mode is missing!
    });

    expect(message.toLowerCase()).toContain('mode');
  });

  /**
   * Test: Reject config with invalid mode value
   *
   * Only specific mode values are supported. Typos or unknown
   * values should be caught at startup.
   */
  it('fails with invalid mode value', async () => {
    const message = await expectGatewayStartFailure({
      mode: 'invalid_mode', // Not a valid mode
      allowlist: ['example.com'],
    });

    expect(message.toLowerCase()).toContain('mode');
  });

  /**
   * Test: Define behavior for allowlist mode without allowlist
   *
   * Edge case: What happens if mode is 'allowlist' but no allowlist
   * is provided?
   *
   * Options:
   * 1. Fail at startup (strict validation)
   * 2. Treat as empty allowlist (block everything)
   * 3. Allow startup with warning
   *
   * This test documents the actual behavior, whichever option
   * was implemented.
   */
  it('defines behavior for allowlist mode without allowlist', async () => {
    let gateway;
    try {
      gateway = await startGateway({
        mode: 'allowlist',
        // allowlist is not provided
      });

      // If we get here, the plugin accepts missing allowlist
      // (probably treats as empty allowlist = block all)
      expect(gateway).toBeDefined();
    } catch (error) {
      // If we get here, the plugin requires allowlist in allowlist mode
      const message = error instanceof Error ? error.message : String(error);
      expect(message.toLowerCase()).toContain('allowlist');
    } finally {
      if (gateway) {
        await gateway.stop();
      }
    }
  });
});
