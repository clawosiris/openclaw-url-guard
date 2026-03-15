import { mkdir, mkdtemp, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import plugin from '../../src/index';

function createTestApi(config: Record<string, unknown> = {}) {
  type HookHandler = (
    event: { toolName: string; params: Record<string, unknown> },
    ctx: Record<string, unknown>
  ) => Promise<{ block?: boolean; blockReason?: string } | void>;

  let hookHandler: HookHandler | null = null;

  const api = {
    id: 'openclaw-url-guard',
    name: 'URL Guard',
    pluginConfig: config,
    logger: {
      debug: vi.fn(),
      info: vi.fn(),
      warn: vi.fn(),
      error: vi.fn(),
    },
    on: (hookName: string, handler: HookHandler) => {
      if (hookName === 'before_tool_call') {
        hookHandler = handler;
      }
    },
    async simulateToolCall(
      toolName: string,
      params: Record<string, unknown>,
      ctx: Record<string, unknown> = {}
    ): Promise<{ block?: boolean; blockReason?: string } | undefined> {
      if (!hookHandler) {
        throw new Error('Hook not registered - did you call plugin.register(api)?');
      }

      const result = await hookHandler({ toolName, params }, ctx);
      return result ?? undefined;
    },
  };

  return api;
}

describe('integration: workspace policy', () => {
  it('applies a workspace-specific allowlist override from hook context', async () => {
    const rootDir = await mkdtemp(join(tmpdir(), 'openclaw-workspace-integration-'));
    const workspaceDir = join(rootDir, 'fintech');
    await mkdir(workspaceDir, { recursive: true });

    try {
      const api = createTestApi({
        mode: 'allowlist',
        allowlist: ['github.com', 'docs.python.org'],
        workspaces: {
          [workspaceDir]: {
            allowlist: ['docs.python.org'],
          },
        },
      });

      plugin.register(api as Parameters<typeof plugin.register>[0]);

      const result = await api.simulateToolCall(
        'web_fetch',
        { url: 'https://github.com/openai/openai-node' },
        { workspacePath: workspaceDir }
      );

      expect(result?.block).toBe(true);
      expect(result?.blockReason?.toLowerCase()).toContain('allowlist');
    } finally {
      await rm(rootDir, { recursive: true, force: true });
    }
  });

  it('falls back to the global policy when workspace context is missing', async () => {
    const rootDir = await mkdtemp(join(tmpdir(), 'openclaw-workspace-integration-'));
    const workspaceDir = join(rootDir, 'fintech');
    await mkdir(workspaceDir, { recursive: true });

    try {
      const api = createTestApi({
        mode: 'allowlist',
        allowlist: ['github.com', 'docs.python.org'],
        workspaces: {
          [workspaceDir]: {
            allowlist: ['docs.python.org'],
          },
        },
      });

      plugin.register(api as Parameters<typeof plugin.register>[0]);

      const result = await api.simulateToolCall('web_fetch', {
        url: 'https://github.com/openai/openai-node',
      });

      expect(result?.block).toBeFalsy();
      expect(api.logger.debug).toHaveBeenCalledWith(
        '[url-guard] Workspace context unavailable; using global policy'
      );
    } finally {
      await rm(rootDir, { recursive: true, force: true });
    }
  });

  it('normalizes workspace paths before matching policies', async () => {
    const rootDir = await mkdtemp(join(tmpdir(), 'openclaw-workspace-integration-'));
    const workspaceDir = join(rootDir, 'research');
    const workspaceSymlink = join(rootDir, 'research-link');
    await mkdir(workspaceDir, { recursive: true });
    await symlink(workspaceDir, workspaceSymlink);

    try {
      const api = createTestApi({
        mode: 'blocklist',
        blocklist: ['malware.com'],
        workspaces: {
          [`${workspaceDir}/`]: {
            blocklist: ['example.com'],
          },
        },
      });

      plugin.register(api as Parameters<typeof plugin.register>[0]);

      const result = await api.simulateToolCall(
        'web_fetch',
        { url: 'https://example.com/' },
        { workspacePath: `${workspaceSymlink}/` }
      );

      expect(result?.block).toBe(true);
      expect(result?.blockReason?.toLowerCase()).toContain('blocklist');
    } finally {
      await rm(rootDir, { recursive: true, force: true });
    }
  });

  it('rejects invalid relative workspace config during registration', () => {
    const api = createTestApi({
      mode: 'allowlist',
      allowlist: ['github.com'],
      workspaces: {
        './relative-workspace': {
          blocklist: ['evil.com'],
        },
      },
    });

    expect(() => plugin.register(api as Parameters<typeof plugin.register>[0])).toThrow(
      /workspace path must be absolute/i
    );
  });

  it('falls back to the global policy when runtime workspacePath is relative', async () => {
    const api = createTestApi({
      mode: 'allowlist',
      allowlist: ['github.com'],
    });

    plugin.register(api as Parameters<typeof plugin.register>[0]);

    const result = await api.simulateToolCall(
      'web_fetch',
      { url: 'https://github.com/openai/openai-node' },
      { workspacePath: './relative-workspace' }
    );

    expect(result?.block).toBeFalsy();
    expect(api.logger.warn).toHaveBeenCalledWith(
      expect.stringMatching(/ignoring non-absolute workspace path/i)
    );
  });

  it('treats empty string workspacePath as unavailable and uses global policy', async () => {
    const api = createTestApi({
      mode: 'allowlist',
      allowlist: ['github.com'],
    });

    plugin.register(api as Parameters<typeof plugin.register>[0]);

    const result = await api.simulateToolCall(
      'web_fetch',
      { url: 'https://github.com/openai/openai-node' },
      { workspacePath: '' }
    );

    expect(result?.block).toBeFalsy();
    expect(api.logger.debug).toHaveBeenCalledWith(
      '[url-guard] Workspace context unavailable; using global policy'
    );
  });
});
