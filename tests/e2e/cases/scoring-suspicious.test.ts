import { describe, expect, it } from 'vitest';
import { invokeToolWithHook } from '../harness';

describe('e2e: scoring system', () => {
  it('blocks URLs below minimum score threshold', async () => {
    const result = await invokeToolWithHook(
      'web_fetch',
      { url: 'https://suspicious-site.com/page' },
      {
        mode: 'allowlist',
        allowlist: ['suspicious-site.com'], // In allowlist but has bad score
        scoring: {
          enabled: true,
          minScore: 0,
          defaultScore: 5,
          rules: [{ domain: 'suspicious-site.com', score: -5, reason: 'Known suspicious' }],
        },
      }
    );

    expect(result.blocked).toBe(true);
    expect(result.reason).toContain('scoring');
  });

  it('allows URLs meeting minimum score threshold', async () => {
    const result = await invokeToolWithHook(
      'web_fetch',
      { url: 'https://trusted-site.com/page' },
      {
        mode: 'allowlist',
        allowlist: ['trusted-site.com'],
        scoring: {
          enabled: true,
          minScore: 0,
          defaultScore: 5,
          rules: [{ domain: 'trusted-site.com', score: 10, reason: 'Highly trusted' }],
        },
      }
    );

    expect(result.blocked).toBe(false);
  });

  it('uses default score when no rule matches', async () => {
    const result = await invokeToolWithHook(
      'web_fetch',
      { url: 'https://unknown-site.com/page' },
      {
        mode: 'allowlist',
        allowlist: ['unknown-site.com'],
        scoring: {
          enabled: true,
          minScore: 0,
          defaultScore: 5, // Above minScore, should allow
          rules: [],
        },
      }
    );

    expect(result.blocked).toBe(false);
  });
});
