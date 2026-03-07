import { describe, expect, it } from 'vitest';
import plugin from '../src/index';
import { extractHostname, isAllowed } from '../src/filters/matcher';
import type { UrlGuardConfig, UrlGuardMode } from '../src/types';

describe('openclaw-url-guard integration tests', () => {
  it('should export the correct plugin structure', () => {
    expect(plugin).toHaveProperty('id', 'openclaw-url-guard');
    expect(plugin).toHaveProperty('name', 'URL Guard');
    expect(plugin).toHaveProperty('version');
    expect(plugin).toHaveProperty('register');
    expect(plugin).toHaveProperty('configSchema');
    expect(typeof plugin.register).toBe('function');
  });

  it('should have valid configuration schema', () => {
    expect(plugin.configSchema).toHaveProperty('type', 'object');
    expect(plugin.configSchema).toHaveProperty('required', ['mode']);
    expect(plugin.configSchema).toHaveProperty('properties');
  });

  it('should correctly extract hostnames from various URL formats', () => {
    expect(extractHostname('https://example.com')).toBe('example.com');
    expect(extractHostname('http://www.example.com:8080/path?query=value')).toBe('www.example.com');
    expect(extractHostname('https://subdomain.example.com:443/')).toBe('subdomain.example.com');
    expect(extractHostname('not a url')).toBeNull();
  });

  it('should correctly apply different security modes', () => {
    const config: UrlGuardConfig = {
      mode: 'allowlist' as UrlGuardMode,
      allowlist: ['example.com', 'trusted.com', '*.trusted.com'],
    };

    expect(isAllowed('https://example.com/path', config)).toBe(true);
    expect(isAllowed('https://trusted.com/path', config)).toBe(true);
    expect(isAllowed('https://sub.trusted.com/path', config)).toBe(true);
    expect(isAllowed('https://evil.com/path', config)).toBe(false);
  });

  it('should work with blocklist mode', () => {
    const config: UrlGuardConfig = {
      mode: 'blocklist' as UrlGuardMode,
      blocklist: ['evil.com', '*.malware.com'],
    };

    expect(isAllowed('https://good.com/path', config)).toBe(true);
    expect(isAllowed('https://evil.com/path', config)).toBe(false);
    expect(isAllowed('https://a.malware.com/path', config)).toBe(false);
  });

  it('should work with hybrid mode', () => {
    const config: UrlGuardConfig = {
      mode: 'hybrid' as UrlGuardMode,
      allowlist: ['*.example.com'],
      blocklist: ['blocked.example.com'],
    };

    expect(isAllowed('https://good.example.com/path', config)).toBe(true);
    expect(isAllowed('https://blocked.example.com/path', config)).toBe(false);
    expect(isAllowed('https://outside.com/path', config)).toBe(false);
  });

  it('should support wildcard patterns', () => {
    const config: UrlGuardConfig = {
      mode: 'allowlist' as UrlGuardMode,
      allowlist: ['*.example.com'],
    };

    expect(isAllowed('https://api.example.com/path', config)).toBe(true);
    expect(isAllowed('https://www.example.com/path', config)).toBe(true);
    expect(isAllowed('https://example.com/path', config)).toBe(false); // No wildcard match
  });
});
