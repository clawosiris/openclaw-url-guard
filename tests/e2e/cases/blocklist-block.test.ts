import { describe, expect, it } from 'vitest';
import { invokeToolWithHook } from '../harness';

describe('e2e: blocklist enforcement', () => {
  it('blocks URL present in blocklist and returns policy error', async () => {
    const result = await invokeToolWithHook(
      'web_fetch',
      { url: 'https://evil.com/malware' },
      {
        mode: 'blocklist',
        blocklist: ['evil.com', '*.malware.org'],
      }
    );

    expect(result.blocked).toBe(true);
    expect(result.reason).toContain('blocklist');
  });

  it('allows URL not in blocklist', async () => {
    const result = await invokeToolWithHook(
      'web_fetch',
      { url: 'https://safe-site.com/page' },
      {
        mode: 'blocklist',
        blocklist: ['evil.com', '*.malware.org'],
      }
    );

    expect(result.blocked).toBe(false);
  });
});
