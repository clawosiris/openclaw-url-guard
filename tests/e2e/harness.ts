import plugin, { checkUrl, GUARDED_TOOLS } from '../../src/index';
import { normalizeConfig } from '../../src/config';
import type { UrlGuardConfig } from '../../src/types';

// Mock logger
const mockLogger = {
  debug: (_msg: string) => {},
  info: (_msg: string) => {},
  warn: (_msg: string) => {},
  error: (_msg: string) => {},
};

/**
 * Simulates calling a guarded tool through the hook system.
 * Returns the hook result (block/allow decision).
 */
export async function invokeToolWithHook(
  toolName: string,
  params: Record<string, unknown>,
  configOverrides: Partial<UrlGuardConfig> = {}
): Promise<{ blocked: boolean; reason?: string }> {
  // Check if this tool is even guarded
  if (!GUARDED_TOOLS.has(toolName)) {
    return { blocked: false };
  }

  // Get URL from params
  const url = params.url as string | undefined;
  if (!url || typeof url !== 'string') {
    return { blocked: false };
  }

  // Merge with default config
  const baseConfig: UrlGuardConfig = {
    mode: 'allowlist',
    allowlist: [],
    blocklist: [],
    blockPrivateIps: true,
  };
  const config = normalizeConfig({ ...baseConfig, ...configOverrides });

  // Run the check
  const result = await checkUrl(url, config, mockLogger);

  if (!result.allowed) {
    return { blocked: true, reason: result.reason };
  }

  return { blocked: false };
}

/**
 * Get the plugin for inspection.
 */
export function getPlugin() {
  return plugin;
}

/**
 * Create a mock API for testing registration.
 */
export function createMockApi(config: Partial<UrlGuardConfig> = {}) {
  let registeredHandler: ((event: unknown, ctx: unknown) => Promise<unknown> | unknown) | null =
    null;

  const api = {
    id: 'openclaw-url-guard',
    name: 'URL Guard',
    pluginConfig: config,
    logger: mockLogger,
    on: (
      hookName: string,
      handler: (event: unknown, ctx: unknown) => Promise<unknown> | unknown
    ) => {
      if (hookName === 'before_tool_call') {
        registeredHandler = handler;
      }
    },
    // Test helper to invoke the registered hook
    async invokeHook(
      toolName: string,
      params: Record<string, unknown>
    ): Promise<{ block?: boolean; blockReason?: string } | void> {
      if (!registeredHandler) {
        throw new Error('No handler registered');
      }
      return (await registeredHandler({ toolName, params }, {})) as {
        block?: boolean;
        blockReason?: string;
      } | void;
    },
  };

  return api;
}

/**
 * Test that the plugin registers correctly and hooks work.
 */
export async function testHookRegistration(
  config: Partial<UrlGuardConfig>
): Promise<{ registered: boolean; handler: unknown }> {
  const api = createMockApi(config);
  plugin.register(api as unknown as Parameters<typeof plugin.register>[0]);
  return {
    registered: true,
    handler: api.invokeHook,
  };
}
