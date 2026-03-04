import { normalizeConfig } from '../config';
import { extractHostname, matchesHostnamePattern } from '../filters/matcher';
import type { FeedResults, ScoreResult, ScoringRule, UrlGuardConfig } from '../types';

function getRulePriority(rule: ScoringRule): number {
  const isWildcard = rule.domain.startsWith('*.');
  const baseLength = isWildcard ? rule.domain.length - 2 : rule.domain.length;
  return (isWildcard ? 0 : 10_000) + baseLength;
}

function getBestMatchingRule(hostname: string, rules: ScoringRule[]): ScoringRule | null {
  let bestRule: ScoringRule | null = null;
  let bestPriority = -1;

  for (const rule of rules) {
    if (!matchesHostnamePattern(hostname, rule.domain)) {
      continue;
    }

    const priority = getRulePriority(rule);
    if (priority > bestPriority) {
      bestPriority = priority;
      bestRule = rule;
    }
  }

  return bestRule;
}

function mapFeedSignalToScore(
  signal: { feed: 'urlhaus' | 'spamhaus'; category: string },
  config: UrlGuardConfig
): number | null {
  const category = signal.category.toLowerCase();

  if (signal.feed === 'urlhaus') {
    if (category === 'online') {
      return config.scoring?.feedScores?.urlhaus?.online ?? null;
    }

    if (category === 'offline') {
      return config.scoring?.feedScores?.urlhaus?.offline ?? null;
    }

    return null;
  }

  if (category.startsWith('abused_legit_')) {
    return config.scoring?.feedScores?.spamhaus?.['abused_legit_*'] ?? null;
  }

  switch (category) {
    case 'botnet_cc':
      return config.scoring?.feedScores?.spamhaus?.botnet_cc ?? null;
    case 'phishing_domain':
      return config.scoring?.feedScores?.spamhaus?.phishing_domain ?? null;
    case 'spammer_domain':
      return config.scoring?.feedScores?.spamhaus?.spammer_domain ?? null;
    case 'abused_redirector':
      return config.scoring?.feedScores?.spamhaus?.abused_redirector ?? null;
    default:
      return null;
  }
}

export function calculateScore(
  url: string,
  config: UrlGuardConfig,
  feedResults?: FeedResults
): ScoreResult {
  const normalizedConfig = normalizeConfig(config);
  const hostname = extractHostname(url);

  if (!hostname) {
    return {
      finalScore: -10,
      sources: [{ score: -10, source: 'url', reason: 'invalid URL' }],
      allowed: false,
    };
  }

  const minScore = normalizedConfig.scoring?.minScore ?? -6;
  const defaultScore = normalizedConfig.scoring?.defaultScore ?? 0;
  const staticRule = getBestMatchingRule(hostname, normalizedConfig.scoring?.rules ?? []);

  if (staticRule) {
    const finalScore = staticRule.score;
    return {
      finalScore,
      sources: [
        {
          score: staticRule.score,
          source: `static:${staticRule.domain}`,
          reason: staticRule.reason,
        },
      ],
      allowed: finalScore >= minScore,
    };
  }

  const feedSources: Array<{ score: number; source: string; reason?: string }> = [];

  for (const signal of feedResults?.signals ?? []) {
    const score = mapFeedSignalToScore(signal, normalizedConfig);
    if (score === null) {
      continue;
    }

    feedSources.push({
      score,
      source: `${signal.feed}:${signal.category}`,
      reason: signal.reason,
    });
  }

  if (feedSources.length > 0) {
    const finalScore = Math.min(...feedSources.map((source) => source.score));
    return {
      finalScore,
      sources: feedSources,
      allowed: finalScore >= minScore,
    };
  }

  if (feedResults?.unavailable && normalizedConfig.threatFeeds?.mode === 'fail-closed') {
    return {
      finalScore: -10,
      sources: [
        {
          score: -10,
          source: 'threat-feed-unavailable',
          reason: feedResults.reason ?? 'threat feed lookup unavailable',
        },
      ],
      allowed: false,
    };
  }

  return {
    finalScore: defaultScore,
    sources: [{ score: defaultScore, source: 'default-score' }],
    allowed: defaultScore >= minScore,
  };
}
