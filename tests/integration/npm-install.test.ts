/**
 * @file integration/npm-install.test.ts
 * @description Tests that verify the plugin works when installed via npm.
 *
 * These tests:
 * 1. Create an isolated OpenClaw profile
 * 2. Install the plugin via `openclaw plugins install @llnvd/openclaw-url-guard`
 * 3. Start a gateway with the plugin
 * 4. Verify basic functionality
 *
 * Prerequisites:
 * - INTEGRATION_TESTS=true environment variable
 * - INTEGRATION_TEST_NPM=true environment variable
 * - `openclaw` binary in PATH
 * - Plugin published to npm (or use OPENCLAW_PLUGIN_NPM_SPEC to override)
 *
 * Run with:
 *   INTEGRATION_TESTS=true INTEGRATION_TEST_NPM=true npm test -- tests/integration/npm-install.test.ts
 */

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { GatewayInstance } from './helpers/gateway';
import { startGateway, hasOpenClawBinary } from './helpers/gateway';

const runNpmTests =
  process.env.INTEGRATION_TESTS === 'true' &&
  process.env.INTEGRATION_TEST_NPM === 'true' &&
  hasOpenClawBinary();

const maybeDescribe = runNpmTests ? describe : describe.skip;

function skipReason(): string {
  if (process.env.INTEGRATION_TESTS !== 'true') {
    return 'set INTEGRATION_TESTS=true';
  }
  if (process.env.INTEGRATION_TEST_NPM !== 'true') {
    return 'set INTEGRATION_TEST_NPM=true to test npm install flow';
  }
  if (!hasOpenClawBinary()) {
    return 'openclaw binary not in PATH';
  }
  return 'unknown';
}

maybeDescribe('integration: npm install flow', () => {
  let gateway: GatewayInstance;

  beforeAll(async () => {
    // This will install via `openclaw plugins install @llnvd/openclaw-url-guard`
    gateway = await startGateway({
      mode: 'allowlist',
      allowlist: ['example.com', 'httpbin.org'],
      pluginSource: 'npm',
    });
  }, 120_000); // Allow 2 minutes for npm install + gateway start

  afterAll(async () => {
    if (gateway) {
      await gateway.stop();
    }
  });

  it('installs and loads the plugin successfully', () => {
    const logs = gateway.getLogs();
    expect(logs).toContain('[url-guard]');
    expect(logs).toContain('Registering URL Guard plugin');
  });

  it('logs the configured mode and allowlist', () => {
    const logs = gateway.getLogs();
    expect(logs).toContain('Mode: allowlist');
    expect(logs).toContain('Allowlist: 2 domains');
  });

  it('registers the hook for guarded tools', () => {
    const logs = gateway.getLogs();
    expect(logs).toContain('Hook registered for: web_fetch, web_search');
  });
});

// Show skip reason if tests are skipped
if (!runNpmTests) {
  describe('integration: npm install flow (skipped)', () => {
    it.skip(`skipped: ${skipReason()}`, () => {});
  });
}
