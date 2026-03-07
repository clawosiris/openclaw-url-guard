/**
 * Tests that verify the hook-based architecture actually works.
 * These tests register the plugin with a mock API and invoke the hook directly.
 */
import { describe, expect, it } from 'vitest';
import plugin from '../src/index';

// Minimal mock of OpenClaw's plugin API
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
      debug: () => {},
      info: () => {},
      warn: () => {},
      error: () => {},
    },
    on: (hookName: string, handler: HookHandler) => {
      if (hookName === 'before_tool_call') {
        hookHandler = handler;
      }
    },
    // Test helper to simulate a tool call through the hook
    async simulateToolCall(
      toolName: string,
      params: Record<string, unknown>
    ): Promise<{ block?: boolean; blockReason?: string } | undefined> {
      if (!hookHandler) {
        throw new Error('Hook not registered - did you call plugin.register(api)?');
      }
      const result = await hookHandler({ toolName, params }, {});
      return result ?? undefined;
    },
  };

  return api;
}

describe('hook-based integration', () => {
  describe('hook registration', () => {
    it('registers before_tool_call hook', () => {
      const api = createTestApi({ mode: 'allowlist', allowlist: [] });
      let hookRegistered = false;

      api.on = (hookName: string) => {
        if (hookName === 'before_tool_call') {
          hookRegistered = true;
        }
      };

      plugin.register(api as Parameters<typeof plugin.register>[0]);

      expect(hookRegistered).toBe(true);
    });
  });

  describe('web_fetch interception', () => {
    it('blocks URLs not in allowlist', async () => {
      const api = createTestApi({
        mode: 'allowlist',
        allowlist: ['safe.com'],
      });

      plugin.register(api as Parameters<typeof plugin.register>[0]);

      const result = await api.simulateToolCall('web_fetch', {
        url: 'https://evil.com/malware',
      });

      expect(result?.block).toBe(true);
      expect(result?.blockReason).toContain('allowlist');
    });

    it('allows URLs in allowlist', async () => {
      const api = createTestApi({
        mode: 'allowlist',
        allowlist: ['safe.com'],
      });

      plugin.register(api as Parameters<typeof plugin.register>[0]);

      const result = await api.simulateToolCall('web_fetch', {
        url: 'https://safe.com/page',
      });

      expect(result?.block).toBeFalsy();
    });

    it('blocks private IPs by default', async () => {
      const api = createTestApi({
        mode: 'blocklist',
        blocklist: [],
        blockPrivateIps: true,
      });

      plugin.register(api as Parameters<typeof plugin.register>[0]);

      const result = await api.simulateToolCall('web_fetch', {
        url: 'http://192.168.1.1/admin',
      });

      expect(result?.block).toBe(true);
      expect(result?.blockReason?.toLowerCase()).toMatch(/private|internal/);
    });
  });

  describe('web_search interception', () => {
    it('does not block web_search without URL param', async () => {
      const api = createTestApi({
        mode: 'allowlist',
        allowlist: ['safe.com'],
      });

      plugin.register(api as Parameters<typeof plugin.register>[0]);

      // web_search typically uses 'query' not 'url'
      const result = await api.simulateToolCall('web_search', {
        query: 'how to code',
      });

      // Should not block since there's no URL to check
      expect(result?.block).toBeFalsy();
    });

    it('blocks web_search if URL param present and blocked', async () => {
      const api = createTestApi({
        mode: 'allowlist',
        allowlist: ['safe.com'],
      });

      plugin.register(api as Parameters<typeof plugin.register>[0]);

      // If someone passes a URL param to web_search, it should be checked
      const result = await api.simulateToolCall('web_search', {
        url: 'https://evil.com/search',
      });

      expect(result?.block).toBe(true);
    });
  });

  describe('non-guarded tools', () => {
    it('does not intercept other tools', async () => {
      const api = createTestApi({
        mode: 'allowlist',
        allowlist: [], // Empty allowlist would block everything
      });

      plugin.register(api as Parameters<typeof plugin.register>[0]);

      // exec is not a guarded tool
      const result = await api.simulateToolCall('exec', {
        command: 'curl https://evil.com',
      });

      // Should not block - not our tool
      expect(result?.block).toBeFalsy();
    });

    it('does not intercept read tool', async () => {
      const api = createTestApi({
        mode: 'allowlist',
        allowlist: [],
      });

      plugin.register(api as Parameters<typeof plugin.register>[0]);

      const result = await api.simulateToolCall('read', {
        path: '/etc/passwd',
      });

      expect(result?.block).toBeFalsy();
    });
  });

  describe('blocklist mode', () => {
    it('blocks URLs in blocklist', async () => {
      const api = createTestApi({
        mode: 'blocklist',
        blocklist: ['evil.com', '*.malware.org'],
      });

      plugin.register(api as Parameters<typeof plugin.register>[0]);

      const result = await api.simulateToolCall('web_fetch', {
        url: 'https://evil.com/payload',
      });

      expect(result?.block).toBe(true);
      expect(result?.blockReason).toContain('blocklist');
    });

    it('allows URLs not in blocklist', async () => {
      const api = createTestApi({
        mode: 'blocklist',
        blocklist: ['evil.com'],
      });

      plugin.register(api as Parameters<typeof plugin.register>[0]);

      const result = await api.simulateToolCall('web_fetch', {
        url: 'https://good.com/page',
      });

      expect(result?.block).toBeFalsy();
    });
  });
});
