import { configSchema, normalizeConfig } from './config';
import { safeWebFetchTool } from './tools/safeFetch';
import { safeWebSearchTool } from './tools/safeSearch';
import type { UrlGuardConfig } from './types';
import pkg from '../package.json';

// Minimal types matching OpenClaw plugin API
interface PluginLogger {
  debug?: (message: string) => void;
  info: (message: string) => void;
  warn: (message: string) => void;
  error: (message: string) => void;
}

interface PluginTool {
  name: string;
  label?: string;
  description: string;
  parameters: Record<string, unknown>;
  execute: (
    id: string,
    params: Record<string, unknown>
  ) => Promise<{
    content: Array<{ type: 'text'; text: string }>;
    details?: unknown;
  }>;
}

interface OpenClawPluginApi {
  id: string;
  name: string;
  pluginConfig?: Record<string, unknown>;
  logger: PluginLogger;
  registerTool: (tool: PluginTool) => void;
}

const plugin = {
  id: 'openclaw-url-guard',
  name: 'URL Guard',
  version: pkg.version,
  description:
    'Guards web tool access with hostname allowlist/blocklist policy and optional URLhaus threat feed integration.',
  configSchema,

  register(api: OpenClawPluginApi) {
    const pluginConfig = normalizeConfig(api.pluginConfig as UrlGuardConfig | undefined);

    api.logger.info(`[url-guard] Registering URL Guard plugin v${pkg.version}`);
    api.logger.info(
      `[url-guard] Mode: ${pluginConfig.mode}, Allowlist: ${pluginConfig.allowlist?.length ?? 0} domains`
    );

    // Register safe_web_fetch tool
    api.registerTool({
      name: 'web_fetch',
      label: 'Web Fetch (Guarded)',
      description: safeWebFetchTool.description,
      parameters: safeWebFetchTool.parameters,
      async execute(_id: string, params: Record<string, unknown>) {
        const ctx = {
          config: pluginConfig,
          runtime: {
            tools: {
              async invoke<T = unknown>(name: string, invokeParams: unknown): Promise<T> {
                if (name === 'web_fetch_raw') {
                  const p = invokeParams as { url: string };
                  const response = await fetch(p.url);
                  return { content: await response.text(), status: response.status } as T;
                }
                throw new Error(`Unknown tool: ${name}`);
              },
            },
          },
          logger: api.logger,
        };

        try {
          const result = await safeWebFetchTool.handler(params, ctx);
          return {
            content: [{ type: 'text' as const, text: JSON.stringify(result, null, 2) }],
            details: undefined,
          };
        } catch (error: unknown) {
          const message = error instanceof Error ? error.message : String(error);
          return {
            content: [{ type: 'text' as const, text: `Error: ${message}` }],
            details: { error: true },
          };
        }
      },
    });

    // Register safe_web_search tool
    api.registerTool({
      name: 'web_search',
      label: 'Web Search (Guarded)',
      description: safeWebSearchTool.description,
      parameters: safeWebSearchTool.parameters,
      async execute(_id: string, params: Record<string, unknown>) {
        const ctx = {
          config: pluginConfig,
          runtime: {
            tools: {
              async invoke<T = unknown>(name: string, _invokeParams: unknown): Promise<T> {
                if (name === 'web_search_raw') {
                  throw new Error('web_search_raw not implemented - needs API integration');
                }
                throw new Error(`Unknown tool: ${name}`);
              },
            },
          },
          logger: api.logger,
        };

        try {
          const result = await safeWebSearchTool.handler(params, ctx);
          return {
            content: [{ type: 'text' as const, text: JSON.stringify(result, null, 2) }],
            details: undefined,
          };
        } catch (error: unknown) {
          const message = error instanceof Error ? error.message : String(error);
          return {
            content: [{ type: 'text' as const, text: `Error: ${message}` }],
            details: { error: true },
          };
        }
      },
    });

    api.logger.info('[url-guard] Tools registered: web_fetch, web_search');
  },
};

export default plugin;
