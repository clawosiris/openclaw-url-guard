/**
 * @file integration/helpers/test-mode.ts
 * @description Test gating helpers for conditional test execution.
 *
 * Integration tests require:
 * 1. INTEGRATION_TESTS=true environment variable
 * 2. `openclaw` binary available in PATH
 *
 * When either requirement is not met, tests are skipped gracefully
 * with an informative message.
 *
 * Usage in test files:
 * ```typescript
 * import { maybeDescribe, canRunRealGateway, skipReason } from './helpers/test-mode';
 *
 * if (!canRunRealGateway) {
 *   maybeDescribe('my tests', () => {
 *     // Tests will be skipped
 *   });
 * }
 *
 * maybeDescribe('my tests', () => {
 *   it('does something', () => { ... });
 * });
 * ```
 */

import { describe, it } from 'vitest';
import { hasOpenClawBinary } from './gateway';

/**
 * Whether integration tests are enabled via environment variable.
 *
 * Set INTEGRATION_TESTS=true to enable:
 * ```bash
 * INTEGRATION_TESTS=true npm run test:integration
 * ```
 */
export const runIntegrationTests = process.env.INTEGRATION_TESTS === 'true';

/**
 * Whether we can actually run integration tests.
 *
 * Requires both:
 * - INTEGRATION_TESTS=true
 * - openclaw binary in PATH
 */
export const canRunRealGateway = runIntegrationTests && hasOpenClawBinary();

/**
 * Conditional describe: runs normally if tests can run, skips otherwise.
 *
 * This allows test files to define tests that are skipped when
 * prerequisites are not met, without causing test failures.
 */
export const maybeDescribe = canRunRealGateway ? describe : describe.skip;

/**
 * Conditional it: runs normally if tests can run, skips otherwise.
 */
export const maybeIt = canRunRealGateway ? it : it.skip;

/**
 * Get a human-readable reason why tests are being skipped.
 *
 * @returns Skip reason message
 */
export function skipReason(): string {
  if (!runIntegrationTests) {
    return 'set INTEGRATION_TESTS=true to run real gateway integration tests';
  }

  if (!hasOpenClawBinary()) {
    return 'openclaw binary is not available in PATH';
  }

  return 'integration tests disabled';
}
