import { describe, expect, it } from 'vitest';
import { invokeToolWithHook } from '../harness';

describe('e2e: trusted URL bypass', () => {
  it('allows URLs in allowlist', async () => {
    const result = await invokeToolWithHook(
      'web_fetch',
      { url: 'https://docs.python.org/3/library/index.html' },
      {
        mode: 'allowlist',
        allowlist: ['docs.python.org', 'developer.mozilla.org'],
      }
    );

    expect(result.blocked).toBe(false);
  });

  it('allows wildcard patterns in allowlist', async () => {
    const result = await invokeToolWithHook(
      'web_fetch',
      { url: 'https://api.github.com/repos/test/test' },
      {
        mode: 'allowlist',
        allowlist: ['*.github.com'],
      }
    );

    expect(result.blocked).toBe(false);
  });

  it('blocks URLs not in allowlist', async () => {
    const result = await invokeToolWithHook(
      'web_fetch',
      { url: 'https://random-site.com/page' },
      {
        mode: 'allowlist',
        allowlist: ['docs.python.org', 'developer.mozilla.org'],
      }
    );

    expect(result.blocked).toBe(true);
    expect(result.reason).toContain('not in allowlist');
  });
});
