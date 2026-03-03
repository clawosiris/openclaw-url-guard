import { describe, expect, it } from 'vitest';
import { extractHostname, isAllowed, matchesHostnamePattern } from '../src/filters/matcher';
import type { UrlGuardConfig } from '../src/types';

describe('matchesHostnamePattern', () => {
  it('matches exact hostnames', () => {
    expect(matchesHostnamePattern('example.com', 'example.com')).toBe(true);
    expect(matchesHostnamePattern('example.com', 'other.com')).toBe(false);
  });

  it('matches wildcard subdomains only', () => {
    expect(matchesHostnamePattern('foo.example.com', '*.example.com')).toBe(true);
    expect(matchesHostnamePattern('bar.foo.example.com', '*.example.com')).toBe(true);
    expect(matchesHostnamePattern('example.com', '*.example.com')).toBe(false);
  });
});

describe('extractHostname', () => {
  it('extracts hostname from URLs with ports, paths, and query strings', () => {
    expect(extractHostname('https://docs.python.org:443/3/library/?a=1')).toBe('docs.python.org');
  });

  it('returns null for invalid URLs', () => {
    expect(extractHostname('not a url')).toBeNull();
  });
});

describe('isAllowed', () => {
  it('supports allowlist mode', () => {
    const config: UrlGuardConfig = {
      mode: 'allowlist',
      allowlist: ['*.example.com', 'docs.python.org'],
    };

    expect(isAllowed('https://api.example.com/path', config)).toBe(true);
    expect(isAllowed('https://docs.python.org/3/', config)).toBe(true);
    expect(isAllowed('https://evil.com', config)).toBe(false);
  });

  it('supports blocklist mode', () => {
    const config: UrlGuardConfig = {
      mode: 'blocklist',
      blocklist: ['bad.example.com', '*.malware.test'],
    };

    expect(isAllowed('https://good.example.com', config)).toBe(true);
    expect(isAllowed('https://bad.example.com', config)).toBe(false);
    expect(isAllowed('https://a.malware.test', config)).toBe(false);
  });

  it('supports hybrid mode', () => {
    const config: UrlGuardConfig = {
      mode: 'hybrid',
      allowlist: ['*.example.com'],
      blocklist: ['blocked.example.com'],
    };

    expect(isAllowed('https://ok.example.com', config)).toBe(true);
    expect(isAllowed('https://blocked.example.com', config)).toBe(false);
    expect(isAllowed('https://outside.com', config)).toBe(false);
  });
});
