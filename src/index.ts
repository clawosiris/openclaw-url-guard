import { isAbsolute } from 'node:path';
import {
  configSchema,
  mergeWorkspaceConfig,
  normalizeConfig,
  normalizeWorkspacePath,
} from './config';
import {
  extractHostname,
  getBlockReason,
  isAllowed,
  isPrivateHostname,
  isPrivateIp,
} from './filters/matcher';
import { lookupUrlhaus } from './filters/urlhaus';
import { calculateScore } from './scoring/engine';
import type {
  BeforeToolCallContext,
  FeedResults,
  UrlGuardConfig,
  UrlGuardConfigInput,
} from './types';
import pkg from '../package.json';

// Minimal types matching OpenClaw plugin API
interface PluginLogger {
  debug?: (message: string) => void;
  info: (message: string) => void;
  warn: (message: string) => void;
  error: (message: string) => void;
}

interface BeforeToolCallEvent {
  toolName: string;
  params: Record<string, unknown>;
  runId?: string;
  toolCallId?: string;
}

interface BeforeToolCallResult {
  block?: boolean;
  blockReason?: string;
  params?: Record<string, unknown>;
}

type BeforeToolCallHandler = (
  event: BeforeToolCallEvent,
  ctx: BeforeToolCallContext
) => Promise<BeforeToolCallResult | void> | BeforeToolCallResult | void;

interface OpenClawPluginApi {
  id: string;
  name: string;
  pluginConfig?: Record<string, unknown>;
  logger: PluginLogger;
  on: (hookName: 'before_tool_call', handler: BeforeToolCallHandler) => void;
}

// Tools we intercept
const GUARDED_TOOLS = new Set(['web_fetch', 'web_search']);

function sanitizeForLog(input: string): string {
  return input.replace(/[\x00-\x1F\x7F]/g, '').slice(0, 2048);
}

function getEffectiveConfig(
  config: UrlGuardConfig,
  workspacePath: string | undefined,
  cache: Map<string, UrlGuardConfig>,
  logger: PluginLogger
): UrlGuardConfig {
  if (!workspacePath) {
    logger.debug?.('[url-guard] Workspace context unavailable; using global policy');
    return config;
  }

  if (!isAbsolute(workspacePath)) {
    logger.warn?.(
      `[url-guard] Ignoring non-absolute workspace path ${sanitizeForLog(workspacePath)}; using global policy`
    );
    return config;
  }

  const normalizedWorkspacePath = normalizeWorkspacePath(workspacePath);
  const cachedConfig = cache.get(normalizedWorkspacePath);
  if (cachedConfig) {
    return cachedConfig;
  }

  const workspaceOverride = config.workspaces?.[normalizedWorkspacePath];
  const effectiveConfig = workspaceOverride
    ? mergeWorkspaceConfig(config, workspaceOverride, logger)
    : config;

  cache.set(normalizedWorkspacePath, effectiveConfig);

  if (!workspaceOverride) {
    logger.debug?.(
      `[url-guard] No workspace policy matched ${sanitizeForLog(normalizedWorkspacePath)}; using global policy`
    );
  }

  return effectiveConfig;
}

/**
 * Check a URL against the guard policy.
 * Returns { allowed: true } or { allowed: false, reason: string }
 */
async function checkUrl(
  url: string,
  config: UrlGuardConfig,
  logger: PluginLogger
): Promise<{ allowed: true } | { allowed: false; reason: string }> {
  const hostname = extractHostname(url);

  if (!hostname) {
    return { allowed: false, reason: 'Invalid URL format' };
  }

  // Check private IP blocking
  if (config.blockPrivateIps && (isPrivateIp(hostname) || isPrivateHostname(hostname))) {
    return { allowed: false, reason: 'Private/internal IP addresses are blocked' };
  }

  // Check allowlist/blocklist policy
  if (!isAllowed(url, config)) {
    const reason = getBlockReason(url, config);
    return { allowed: false, reason: `URL blocked: ${reason}` };
  }

  // Check threat feeds if enabled
  let feedResults: FeedResults | undefined;
  if (config.threatFeeds?.urlhaus) {
    try {
      const urlhausResult = await lookupUrlhaus(url);
      if (urlhausResult.listed) {
        return {
          allowed: false,
          reason: `URL blocked by threat feed: ${urlhausResult.reason ?? 'listed in URLhaus'}`,
        };
      }
      if (urlhausResult.feedSignals) {
        feedResults = { signals: urlhausResult.feedSignals };
      }
      if (urlhausResult.unavailable) {
        feedResults = { unavailable: true, reason: urlhausResult.reason };
        if (config.threatFeeds.mode === 'fail-closed') {
          return {
            allowed: false,
            reason: 'Threat feed unavailable and fail-closed mode is enabled',
          };
        }
        logger.warn?.(`[url-guard] Threat feed unavailable: ${urlhausResult.reason}`);
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      logger.warn?.(`[url-guard] Threat feed lookup failed: ${message}`);
      if (config.threatFeeds.mode === 'fail-closed') {
        return {
          allowed: false,
          reason: 'Threat feed lookup failed and fail-closed mode is enabled',
        };
      }
    }
  }

  // Apply scoring if enabled
  if (config.scoring?.enabled) {
    const scoreResult = calculateScore(url, config, feedResults);
    if (!scoreResult.allowed) {
      const sources = scoreResult.sources.map((s) => s.source).join(', ');
      return {
        allowed: false,
        reason: `URL blocked by scoring (score: ${scoreResult.finalScore}, sources: ${sources})`,
      };
    }
  }

  return { allowed: true };
}

const plugin = {
  id: 'openclaw-url-guard',
  name: 'URL Guard',
  version: pkg.version,
  description:
    'Guards web tool access with hostname allowlist/blocklist policy and optional URLhaus threat feed integration.',
  configSchema,

  register(api: OpenClawPluginApi) {
    const config = normalizeConfig(api.pluginConfig as UrlGuardConfigInput | undefined, api.logger);
    const workspaceConfigCache = new Map<string, UrlGuardConfig>();

    api.logger.info(`[url-guard] Registering URL Guard plugin v${pkg.version}`);
    api.logger.info(
      `[url-guard] Mode: ${config.mode}, Allowlist: ${config.allowlist?.length ?? 0} domains, ` +
        `Blocklist: ${config.blocklist?.length ?? 0} domains`
    );

    if (config.threatFeeds?.urlhaus) {
      api.logger.info(
        `[url-guard] URLhaus threat feed enabled (mode: ${config.threatFeeds.mode ?? 'fail-open'})`
      );
    }

    if (config.scoring?.enabled) {
      api.logger.info(
        `[url-guard] Scoring enabled (minScore: ${config.scoring.minScore ?? -6}, ` +
          `rules: ${config.scoring.rules?.length ?? 0})`
      );
    }

    // Register the before_tool_call hook to intercept web_fetch and web_search
    api.on('before_tool_call', async (event, ctx) => {
      // Only intercept guarded tools
      if (!GUARDED_TOOLS.has(event.toolName)) {
        return;
      }

      // Extract URL from params
      const url = event.params.url as string | undefined;
      if (!url || typeof url !== 'string') {
        // No URL parameter - let it through (tool will handle the error)
        return;
      }

      const effectiveConfig = getEffectiveConfig(
        config,
        ctx.workspacePath,
        workspaceConfigCache,
        api.logger
      );

      // Check the URL against our policy
      const result = await checkUrl(url, effectiveConfig, api.logger);

      if (!result.allowed) {
        api.logger.info?.(
          `[url-guard] Blocked ${event.toolName}: ${sanitizeForLog(url)} - ${sanitizeForLog(result.reason)}`
        );
        return {
          block: true,
          blockReason: result.reason,
        };
      }

      // URL is allowed - let the tool execute
      api.logger.debug?.(`[url-guard] Allowed ${event.toolName}: ${sanitizeForLog(url)}`);
      return;
    });

    api.logger.info('[url-guard] Hook registered for: web_fetch, web_search');
  },
};

export default plugin;

// Export internals for testing
export { checkUrl, GUARDED_TOOLS, getEffectiveConfig };
