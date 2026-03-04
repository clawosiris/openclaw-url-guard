import { describe, expect, it } from 'vitest';
import { createTestContext, invokeTools } from '../harness';
import { scoringDisabledConfig } from '../fixtures/config';
import { blockedUrls } from '../fixtures/test-urls';

describe('e2e: backward compatibility', () => {
  it('uses legacy policy behavior when scoring is disabled', async () => {
    const testContext = createTestContext(scoringDisabledConfig);

    const result = await invokeTools('safe_web_fetch', { url: blockedUrls[1] }, testContext);

    expect(result).toEqual({
      error: 'URL blocked by policy',
      hostname: 'risky.test',
      reason: 'not in allowlist',
    });
    expect(testContext.invokeMock).not.toHaveBeenCalled();
    expect(testContext.logger.warn).toHaveBeenCalledWith('safe_web_fetch blocked URL', {
      hostname: 'risky.test',
      reason: 'not in allowlist',
    });
  });
});
