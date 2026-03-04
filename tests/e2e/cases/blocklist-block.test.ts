import { describe, expect, it } from 'vitest';
import { createTestContext, invokeTools } from '../harness';
import { hybridModeConfig } from '../fixtures/config';
import { blockedUrls } from '../fixtures/test-urls';

describe('e2e: blocklist enforcement', () => {
  it('blocks URL present in blocklist and returns policy error', async () => {
    const testContext = createTestContext(hybridModeConfig);

    const result = await invokeTools('safe_web_fetch', { url: blockedUrls[0] }, testContext);

    expect(result).toEqual({
      error: 'URL blocked by policy',
      hostname: 'blocked.test',
      reason: 'in blocklist',
    });
    expect(testContext.invokeMock).not.toHaveBeenCalled();
  });
});
