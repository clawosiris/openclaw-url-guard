import { mkdir, mkdtemp, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { mergeWorkspaceConfig, normalizeConfig, normalizeWorkspacePath } from '../src/config';
import { getEffectiveConfig } from '../src/index';
import type { UrlGuardConfig } from '../src/types';

describe('workspace policy configuration', () => {
  it('normalizes workspace keys to absolute realpaths', async () => {
    const rootDir = await mkdtemp(join(tmpdir(), 'openclaw-workspace-policy-'));
    const workspaceDir = join(rootDir, 'workspace');
    const workspaceSymlink = join(rootDir, 'workspace-link');

    await rm(workspaceDir, { recursive: true, force: true }).catch(() => {});
    await rm(workspaceSymlink, { recursive: true, force: true }).catch(() => {});
    await mkdir(workspaceDir, { recursive: true });
    await symlink(workspaceDir, workspaceSymlink);

    try {
      const config = normalizeConfig({
        mode: 'hybrid',
        allowlist: ['github.com', 'docs.python.org'],
        blocklist: ['malware.com'],
        workspaces: {
          [`${workspaceSymlink}/`]: {
            allowlist: ['github.com'],
            blocklist: ['evil.com'],
          },
        },
      });

      expect(config.workspaces).toEqual({
        [normalizeWorkspacePath(workspaceDir)]: {
          allowlist: ['github.com'],
          blocklist: ['evil.com'],
        },
      });
    } finally {
      await rm(rootDir, { recursive: true, force: true });
    }
  });

  it('rejects relative workspace paths', () => {
    expect(() =>
      normalizeConfig({
        mode: 'allowlist',
        allowlist: ['github.com'],
        workspaces: {
          './relative-workspace': {
            blocklist: ['evil.com'],
          },
        },
      })
    ).toThrow(/workspace path must be absolute/i);
  });

  it('warns on non-existent workspace paths without failing', () => {
    const logger = {
      warn: vi.fn(),
    };
    const missingWorkspace = join(tmpdir(), `openclaw-missing-${Date.now()}`);

    const config = normalizeConfig(
      {
        mode: 'allowlist',
        allowlist: ['github.com'],
        workspaces: {
          [missingWorkspace]: {
            blocklist: ['evil.com'],
          },
        },
      },
      logger
    );

    expect(config.workspaces?.[normalizeWorkspacePath(missingWorkspace)]).toEqual({
      blocklist: ['evil.com'],
      allowlist: undefined,
    });
    expect(logger.warn).toHaveBeenCalledWith(expect.stringMatching(/does not exist/i));
  });

  it('accepts an empty workspaces object', () => {
    const config = normalizeConfig({
      mode: 'blocklist',
      blocklist: ['evil.com'],
      workspaces: {},
    });

    expect(config.workspaces).toEqual({});
  });

  it('merges workspace allowlist by intersection and blocklist by union', () => {
    const merged = mergeWorkspaceConfig(
      normalizeConfig({
        mode: 'hybrid',
        allowlist: ['github.com', 'docs.python.org'],
        blocklist: ['malware.com'],
        blockPrivateIps: false,
      }),
      {
        allowlist: ['docs.python.org', 'api.stripe.com'],
        blocklist: ['evil.com'],
      }
    );

    expect(merged.mode).toBe('hybrid');
    expect(merged.allowlist).toEqual(['docs.python.org']);
    expect(merged.blocklist).toEqual(['malware.com', 'evil.com']);
    expect(merged.blockPrivateIps).toBe(false);
  });

  it('inherits global fields when workspace override omits them', () => {
    const globalConfig = normalizeConfig({
      mode: 'hybrid',
      allowlist: ['github.com'],
      blocklist: ['malware.com'],
      threatFeeds: {
        urlhaus: true,
        mode: 'fail-closed',
      },
      scoring: {
        enabled: true,
        defaultScore: 1,
        minScore: -4,
        rules: [{ domain: 'github.com', score: 10, reason: 'trusted' }],
      },
    });

    const merged = mergeWorkspaceConfig(globalConfig, {
      blocklist: ['evil.com'],
    });

    expect(merged.mode).toBe('hybrid');
    expect(merged.allowlist).toEqual(['github.com']);
    expect(merged.blocklist).toEqual(['malware.com', 'evil.com']);
    expect(merged.threatFeeds).toEqual(globalConfig.threatFeeds);
    expect(merged.scoring).toEqual(globalConfig.scoring);
  });

  it('rejects duplicate workspace keys that normalize to the same path', async () => {
    const rootDir = await mkdtemp(join(tmpdir(), 'openclaw-workspace-policy-'));
    const workspaceDir = join(rootDir, 'workspace');
    const workspaceSymlink = join(rootDir, 'workspace-link');
    await mkdir(workspaceDir, { recursive: true });
    await symlink(workspaceDir, workspaceSymlink);

    try {
      expect(() =>
        normalizeConfig({
          mode: 'allowlist',
          allowlist: ['github.com'],
          workspaces: {
            [workspaceDir]: {
              allowlist: ['github.com'],
            },
            [`${workspaceSymlink}/`]: {
              blocklist: ['evil.com'],
            },
          },
        })
      ).toThrow(/normalize to the same path/i);
    } finally {
      await rm(rootDir, { recursive: true, force: true });
    }
  });

  it('warns when workspace allowlist intersection is empty', () => {
    const logger = { warn: vi.fn() };

    const merged = mergeWorkspaceConfig(
      normalizeConfig({
        mode: 'allowlist',
        allowlist: ['github.com'],
      }),
      {
        allowlist: ['docs.python.org'],
      },
      logger
    );

    expect(merged.allowlist).toEqual([]);
    expect(logger.warn).toHaveBeenCalledWith(expect.stringMatching(/intersection is empty/i));
  });

  it('inherits the global mode for workspace configs', () => {
    const merged = mergeWorkspaceConfig(
      normalizeConfig({
        mode: 'allowlist',
        allowlist: ['github.com'],
      }),
      {
        allowlist: ['github.com'],
      }
    );

    expect(merged.mode).toBe('allowlist');
  });

  it('caches effective configs per normalized workspace path', async () => {
    const rootDir = await mkdtemp(join(tmpdir(), 'openclaw-workspace-policy-'));
    const workspaceDir = join(rootDir, 'workspace');
    const workspaceSymlink = join(rootDir, 'workspace-link');
    await mkdir(workspaceDir, { recursive: true });
    await symlink(workspaceDir, workspaceSymlink);

    try {
      const config = normalizeConfig({
        mode: 'allowlist',
        allowlist: ['github.com', 'docs.python.org'],
        workspaces: {
          [workspaceDir]: {
            allowlist: ['docs.python.org'],
          },
        },
      });
      const cache = new Map<string, UrlGuardConfig>();
      const logger = { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() };

      const first = getEffectiveConfig(config, workspaceDir, cache, logger);
      const second = getEffectiveConfig(config, `${workspaceSymlink}/`, cache, logger);

      expect(first).toBe(second);
      expect(first.allowlist).toEqual(['docs.python.org']);
      expect(cache.size).toBe(1);
    } finally {
      await rm(rootDir, { recursive: true, force: true });
    }
  });
});
