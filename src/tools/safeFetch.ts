import { normalizeConfig } from '../config';
import { validateDnsResolution } from '../filters/dns';
import {
  extractHostname,
  getBlockReason,
  isAllowed,
  isPrivateHostname,
  isPrivateIp,
} from '../filters/matcher';
import { fetchWithRedirectValidation } from '../filters/redirect';
import { lookupUrlhaus } from '../filters/urlhaus';
import { calculateScore } from '../scoring/engine';
import type {
  FeedResults,
  ScoreResult,
  ToolDefinition,
  ToolContext,
  UrlGuardConfig,
  WebFetchParams,
} from '../types';

function blockedResponse(
  config: UrlGuardConfig,
  hostname: string | null,
  reason: string,
  scoreResult?: ScoreResult
): Record<string, string | number | unknown[]> {
  const response: Record<string, string | number | unknown[]> = {
    error: 'URL blocked by policy',
    hostname: hostname ?? 'unknown',
  };

  if (config.logging?.verboseErrors) {
    response.reason = reason;
  }

  if (config.logging?.verboseErrors && scoreResult) {
    response.score = scoreResult.finalScore;
    response.scoreSources = scoreResult.sources;
  }

  return response;
}

function logBlockedUrl(
  ctx: ToolContext,
  hostname: string | null,
  reason: string,
  scoreResult?: ScoreResult
): void {
  const config = normalizeConfig(ctx.config as UrlGuardConfig | undefined);
  if (!config.logging?.enabled || !config.logging.logBlocked) {
    return;
  }

  const logData: Record<string, unknown> = {
    hostname: hostname ?? 'unknown',
    reason,
  };

  if (scoreResult) {
    logData.score = scoreResult.finalScore;
    logData.scoreSources = scoreResult.sources;
  }

  ctx.logger?.warn?.('safe_web_fetch blocked URL', logData);
}

function logSuspiciousUrl(
  ctx: ToolContext,
  hostname: string | null,
  scoreResult: ScoreResult
): void {
  const config = normalizeConfig(ctx.config as UrlGuardConfig | undefined);
  if (!config.logging?.enabled) {
    return;
  }

  if (scoreResult.finalScore > -3 || scoreResult.finalScore < -6) {
    return;
  }

  ctx.logger?.warn?.('safe_web_fetch suspicious URL allowed', {
    hostname: hostname ?? 'unknown',
    score: scoreResult.finalScore,
    scoreSources: scoreResult.sources,
  });
}

function buildFeedResults(urlhausResult: Awaited<ReturnType<typeof lookupUrlhaus>>): FeedResults {
  return {
    signals: urlhausResult.feedSignals,
    unavailable: urlhausResult.unavailable,
    reason: urlhausResult.reason,
  };
}

async function executeFetchWithSsrfProtection(
  url: string,
  input: WebFetchParams,
  config: UrlGuardConfig
): Promise<
  | { blocked: true; reason: string }
  | { blocked: false; response?: Response; useRuntimeInvoke: boolean }
> {
  const hostname = extractHostname(url);
  if (!hostname) {
    return { blocked: true, reason: 'invalid URL' };
  }

  if (config.ssrf?.validateDns !== false) {
    const dnsResult = await validateDnsResolution(hostname, config.ssrf?.dnsTimeoutMs);
    if (!dnsResult.allowed) {
      return {
        blocked: true,
        reason:
          dnsResult.error ?? `DNS resolved to private IP: ${dnsResult.blockedAddress ?? 'unknown'}`,
      };
    }
  }

  if (config.ssrf?.validateRedirects !== false) {
    const options = { ...input } as Record<string, unknown>;
    delete options.url;
    const redirectResult = await fetchWithRedirectValidation(
      url,
      config,
      options as RequestInit,
      config.ssrf?.maxRedirects
    );
    if (!redirectResult.allowed) {
      return {
        blocked: true,
        reason: redirectResult.blockReason ?? 'redirect validation blocked request',
      };
    }

    return { blocked: false, response: redirectResult.response, useRuntimeInvoke: false };
  }

  return { blocked: false, useRuntimeInvoke: true };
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
      return blockedResponse(normalizeConfig(ctx.config), null, 'missing URL');
    }

    const config = normalizeConfig(ctx.config);
    const hostname = extractHostname(url);
    if (
      hostname &&
      config.blockPrivateIps &&
      (isPrivateIp(hostname) || isPrivateHostname(hostname))
    ) {
      const reason = 'private or internal hostname/IP blocked';
      logBlockedUrl(ctx, hostname, reason);
      return blockedResponse(config, hostname, reason);
    }

    if (config.scoring?.enabled) {
      const preFeedScore = calculateScore(url, config);
      if (preFeedScore.finalScore >= 7 && preFeedScore.allowed) {
        const fetchResult = await executeFetchWithSsrfProtection(url, input, config);
        if (fetchResult.blocked) {
          logBlockedUrl(ctx, hostname, fetchResult.reason, preFeedScore);
          return blockedResponse(config, hostname, fetchResult.reason, preFeedScore);
        }

        if (fetchResult.useRuntimeInvoke) {
          return ctx.runtime.tools.invoke('web_fetch', params);
        }

        return fetchResult.response;
      }

      let feedResults: FeedResults | undefined;
      if (config.threatFeeds?.urlhaus) {
        const threat = await lookupUrlhaus(url);
        feedResults = buildFeedResults(threat);
      }

      const scoreResult = calculateScore(url, config, feedResults);
      if (!scoreResult.allowed) {
        const reason = `trust score ${scoreResult.finalScore} below minimum ${config.scoring.minScore}`;
        logBlockedUrl(ctx, hostname, reason, scoreResult);
        return blockedResponse(config, hostname, reason, scoreResult);
      }

      logSuspiciousUrl(ctx, hostname, scoreResult);
      const fetchResult = await executeFetchWithSsrfProtection(url, input, config);
      if (fetchResult.blocked) {
        logBlockedUrl(ctx, hostname, fetchResult.reason, scoreResult);
        return blockedResponse(config, hostname, fetchResult.reason, scoreResult);
      }

      if (fetchResult.useRuntimeInvoke) {
        return ctx.runtime.tools.invoke('web_fetch', params);
      }

      return fetchResult.response;
    }

    if (!isAllowed(url, config)) {
      const reason = getBlockReason(url, config);
      logBlockedUrl(ctx, hostname, reason);
      return blockedResponse(config, hostname, reason);
    }

    if (config.threatFeeds?.urlhaus) {
      const threat = await lookupUrlhaus(url);
      if (threat.listed) {
        const reason = threat.reason ?? 'listed by URLhaus';
        logBlockedUrl(ctx, hostname, reason);
        return blockedResponse(config, hostname, reason);
      }

      if (threat.unavailable && config.threatFeeds.mode === 'fail-closed') {
        const reason = threat.reason ?? 'urlhaus lookup unavailable';
        logBlockedUrl(ctx, hostname, reason);
        return blockedResponse(config, hostname, reason);
      }
    }
    const fetchResult = await executeFetchWithSsrfProtection(url, input, config);
    if (fetchResult.blocked) {
      logBlockedUrl(ctx, hostname, fetchResult.reason);
      return blockedResponse(config, hostname, fetchResult.reason);
    }

    if (fetchResult.useRuntimeInvoke) {
      return ctx.runtime.tools.invoke('web_fetch', params);
    }

    return fetchResult.response;
  },
};
