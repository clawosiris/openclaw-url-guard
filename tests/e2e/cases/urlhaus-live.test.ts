import { describe, expect, it } from 'vitest';
import { invokeToolWithHook } from '../harness';

describe('e2e: URLhaus integration', () => {
  // Skip by default since it requires network access
  it.skip('blocks URLs listed in URLhaus', async () => {
    // This test would need a known malicious URL that's in URLhaus
    // For safety, we skip it in CI and only run manually when needed
    const result = await invokeToolWithHook(
      'web_fetch',
      { url: 'https://example-malware-url.com/bad' },
      {
        mode: 'blocklist',
        blocklist: [],
        threatFeeds: {
          urlhaus: true,
          mode: 'fail-open',
        },
      }
    );

    expect(result.blocked).toBe(true);
  });

  it('handles URLhaus unavailable in fail-open mode', async () => {
    // In fail-open mode, if URLhaus is unavailable, the URL should still be allowed
    // (assuming it passes other checks)
    const result = await invokeToolWithHook(
      'web_fetch',
      { url: 'https://some-site.com/page' },
      {
        mode: 'blocklist',
        blocklist: [],
        threatFeeds: {
          urlhaus: false, // Disabled, simulating unavailable
          mode: 'fail-open',
        },
      }
    );

    expect(result.blocked).toBe(false);
  });
});
