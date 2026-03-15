import { describe, expect, it, vi } from 'vitest';
import { normalizeConfig } from '../src/config';
import {
  BLOCKLIST_PRESETS,
  PRESETS,
  resolveAllowlist,
  resolveBlocklist,
} from '../src/lists/presets';

describe('curated presets', () => {
  it('resolves a single allowlist preset string', () => {
    const resolved = resolveAllowlist('preset:minimal');
    expect(resolved).toEqual(PRESETS.minimal);
  });

  it('resolves mixed allowlist entries and deduplicates', () => {
    const resolved = resolveAllowlist(['preset:minimal', 'github.com', 'custom.company.dev']);

    expect(resolved).toContain('github.com');
    expect(resolved).toContain('custom.company.dev');
    expect(resolved.filter((entry) => entry === 'github.com')).toHaveLength(1);
  });

  it('resolves blocklist presets', () => {
    const resolved = resolveBlocklist('preset:threats');
    expect(resolved).toEqual(BLOCKLIST_PRESETS.threats);
  });

  it('warns and skips unknown presets', () => {
    const logger = { warn: vi.fn() };
    const resolved = resolveAllowlist(['preset:missing', 'example.com'], logger);

    expect(resolved).toEqual(['example.com']);
    expect(logger.warn).toHaveBeenCalledWith(
      expect.stringContaining('Unknown allowlist preset: missing')
    );
  });

  it('builds developer and enterprise presets as expected unions', () => {
    const developerExpected = new Set([
      ...PRESETS.docs,
      ...PRESETS.code,
      ...PRESETS.packages,
      ...PRESETS.reference,
    ]);
    const enterpriseExpected = new Set([...PRESETS.developer, ...PRESETS.cloud]);

    expect(new Set(PRESETS.developer)).toEqual(developerExpected);
    expect(new Set(PRESETS.enterprise)).toEqual(enterpriseExpected);
  });
});

describe('config normalization with presets', () => {
  it('expands allowlist preset strings', () => {
    const config = normalizeConfig({
      mode: 'allowlist',
      allowlist: 'preset:developer',
    });

    expect(config.allowlist).toEqual(PRESETS.developer);
  });

  it('expands mixed allowlist and blocklist presets', () => {
    const config = normalizeConfig({
      mode: 'hybrid',
      allowlist: ['preset:docs', 'internal.company.dev'],
      blocklist: ['preset:threats', 'bad.company.dev'],
    });

    expect(config.allowlist).toContain('internal.company.dev');
    expect(config.allowlist).toContain('docs.python.org');
    expect(config.blocklist).toContain('bad.company.dev');
    expect(config.blocklist).toContain(BLOCKLIST_PRESETS.threats[0]);
  });

  it('keeps array-based configs backward compatible', () => {
    const config = normalizeConfig({
      mode: 'allowlist',
      allowlist: ['example.com', 'api.example.com'],
    });

    expect(config.allowlist).toEqual(['example.com', 'api.example.com']);
  });

  it('supports workspace overrides as string or array', () => {
    const config = normalizeConfig({
      mode: 'allowlist',
      allowlist: ['example.com', 'api.example.com'],
      workspaces: {
        '/tmp/workspace': {
          allowlist: 'api.example.com',
          blocklist: ['bad.example.com'],
        },
      },
    });

    expect(config.workspaces?.['/tmp/workspace']).toEqual({
      allowlist: ['api.example.com'],
      blocklist: ['bad.example.com'],
    });
  });
});
