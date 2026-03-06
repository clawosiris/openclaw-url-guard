import { describe, it } from 'vitest';
import { hasOpenClawBinary } from './gateway';

export const runIntegrationTests = process.env.INTEGRATION_TESTS === 'true';
export const canRunRealGateway = runIntegrationTests && hasOpenClawBinary();

export const maybeDescribe = canRunRealGateway ? describe : describe.skip;
export const maybeIt = canRunRealGateway ? it : it.skip;

export function skipReason(): string {
  if (!runIntegrationTests) {
    return 'set INTEGRATION_TESTS=true to run real gateway integration tests';
  }

  if (!hasOpenClawBinary()) {
    return 'openclaw binary is not available in PATH';
  }

  return 'integration tests disabled';
}
