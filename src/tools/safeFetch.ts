import { normalizeConfig } from '../config';
import { extractHostname, getBlockReason, isAllowed } from '../filters/matcher';
import { lookupUrlhaus } from '../filters/urlhaus';
import type { ToolDefinition, ToolContext, UrlGuardConfig, WebFetchParams } from '../types';

function blockedResponse(hostname: string | null, reason: string): Record<string, string> {
  return {
    error: 'URL blocked by policy',
    hostname: hostname ?? 'unknown',
    reason,
  };
}

function logBlockedUrl(ctx: ToolContext, hostname: string | null, reason: string): void {
  const config = normalizeConfig(ctx.config as UrlGuardConfig | undefined);
  if (!config.logging?.enabled || !config.logging.logBlocked) {
    return;
  }

  ctx.logger?.warn?.('safe_web_fetch blocked URL', {
    hostname: hostname ?? 'unknown',
    reason,
  });
}

export const safeWebFetchTool: ToolDefinition = {
  name: 'safe_web_fetch',
  description: 'Fetch URL content (filtered by security policy)',
  parameters: {
    type: 'object',
    required: ['url'],
    properties: {
      url: { type: 'string', format: 'uri' },
    },
    additionalProperties: true,
  },
  handler: async (params: Record<string, unknown>, ctx: ToolContext): Promise<unknown> => {
    const input = params as WebFetchParams;
    const url = input.url;

    if (typeof url !== 'string' || url.trim().length === 0) {
      return blockedResponse(null, 'missing URL');
    }

    const config = normalizeConfig(ctx.config);
    const hostname = extractHostname(url);

    if (!isAllowed(url, config)) {
      const reason = getBlockReason(url, config);
      logBlockedUrl(ctx, hostname, reason);
      return blockedResponse(hostname, reason);
    }

    if (config.threatFeeds?.urlhaus) {
      const threat = await lookupUrlhaus(url);
      if (threat.listed) {
        const reason = threat.reason ?? 'listed by URLhaus';
        logBlockedUrl(ctx, hostname, reason);
        return blockedResponse(hostname, reason);
      }

      if (threat.unavailable && config.threatFeeds.mode === 'fail-closed') {
        const reason = threat.reason ?? 'urlhaus lookup unavailable';
        logBlockedUrl(ctx, hostname, reason);
        return blockedResponse(hostname, reason);
      }
    }

    return ctx.runtime.tools.invoke('web_fetch', params);
  },
};
