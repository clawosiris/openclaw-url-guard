import { normalizeConfig } from '../config';
import { extractHostname, getBlockReason, isAllowed } from '../filters/matcher';
import type { ToolContext, ToolDefinition, UrlGuardConfig } from '../types';

interface SearchResultLike {
  url?: unknown;
  link?: unknown;
  [key: string]: unknown;
}

function getResultUrl(result: SearchResultLike): string | null {
  if (typeof result.url === 'string') {
    return result.url;
  }

  if (typeof result.link === 'string') {
    return result.link;
  }

  return null;
}

function filterResults(
  results: SearchResultLike[],
  config: UrlGuardConfig,
  ctx: ToolContext
): SearchResultLike[] {
  return results.filter((result) => {
    const url = getResultUrl(result);
    if (!url) {
      return true;
    }

    const allowed = isAllowed(url, config);
    if (!allowed && config.logging?.enabled && config.logging.logBlocked) {
      const hostname = extractHostname(url);
      ctx.logger?.info?.('safe_web_search filtered result', {
        hostname: hostname ?? 'unknown',
        reason: getBlockReason(url, config),
      });
    }

    return allowed;
  });
}

export const safeWebSearchTool: ToolDefinition = {
  name: 'safe_web_search',
  description: 'Search web content (results filtered by security policy)',
  parameters: {
    type: 'object',
    additionalProperties: true,
  },
  handler: async (params: Record<string, unknown>, ctx: ToolContext): Promise<unknown> => {
    const config = normalizeConfig(ctx.config);
    const nativeResult = await ctx.runtime.tools.invoke<unknown>('web_search', params);

    if (Array.isArray(nativeResult)) {
      return filterResults(nativeResult as SearchResultLike[], config, ctx);
    }

    if (
      nativeResult &&
      typeof nativeResult === 'object' &&
      Array.isArray((nativeResult as Record<string, unknown>).results)
    ) {
      const resultContainer = nativeResult as Record<string, unknown>;
      return {
        ...resultContainer,
        results: filterResults(resultContainer.results as SearchResultLike[], config, ctx),
      };
    }

    return nativeResult;
  },
};
