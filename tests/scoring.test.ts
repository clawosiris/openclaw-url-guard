/**
 * @file scoring.test.ts
 * @description Unit tests for the URL trust scoring engine.
 *
 * The scoring system provides graduated trust levels (-10 to +10) instead of
 * binary allow/block decisions. This enables more nuanced policy:
 *
 * Score ranges:
 *   +10 to +7  : Trusted     - Always allow, skip threat feed checks
 *   +6 to +3   : Preferred   - Allow, still check threat feeds
 *   +2 to -2   : Neutral     - Default for unknown domains
 *   -3 to -6   : Suspicious  - Allow with warning logged
 *   -7 to -9   : Risky       - Block by default
 *   -10        : Forbidden   - Always block, no override
 *
 * Score sources (in priority order):
 *   1. Static config rules (highest priority)
 *   2. Threat feed signals (URLhaus, Spamhaus)
 *   3. Default score (fallback)
 */

import { describe, expect, it } from 'vitest';
import { calculateScore } from '../src/scoring/engine';
import type { UrlGuardConfig } from '../src/types';

/**
 * Base configuration for scoring tests.
 * Uses allowlist mode with scoring enabled and a minScore threshold of -6.
 */
const baseConfig: UrlGuardConfig = {
  mode: 'allowlist',
  allowlist: ['docs.python.org'],
  scoring: {
    enabled: true,
    defaultScore: 0,
    minScore: -6,
    rules: [],
  },
};

describe('calculateScore', () => {
  /**
   * Test: Default score for unknown domains
   *
   * When no static rules match and no threat feed signals are present,
   * the URL receives the configured defaultScore (0 in this case).
   *
   * The result includes metadata about the score source for transparency.
   */
  it('uses default score when no rules or feed signals match', () => {
    const result = calculateScore('https://unknown.example/path', baseConfig);

    expect(result).toEqual({
      finalScore: 0,
      sources: [{ score: 0, source: 'default-score' }],
      allowed: true, // 0 >= -6 (minScore), so allowed
    });
  });

  /**
   * Test: Static rules override threat feed signals
   *
   * Static configuration rules have HIGHER priority than threat feeds.
   * This allows operators to explicitly trust a domain even if a threat
   * feed flags it (useful for false positives or internal domains).
   *
   * The test also verifies that more specific rules (exact domain) take
   * precedence over less specific rules (wildcard).
   */
  it('uses the most specific static rule and ignores feed scores', () => {
    const config: UrlGuardConfig = {
      ...baseConfig,
      scoring: {
        ...baseConfig.scoring,
        rules: [
          // Less specific wildcard rule
          { domain: '*.example.com', score: -4, reason: 'wildcard rule' },
          // More specific exact domain rule - this one wins
          { domain: 'api.example.com', score: 8, reason: 'trusted API' },
        ],
      },
    };

    // Even with URLhaus signals, the static rule takes precedence
    const result = calculateScore('https://api.example.com/v1', config, {
      signals: [{ feed: 'urlhaus', category: 'online', reason: 'urlhaus online' }],
    });

    expect(result).toEqual({
      finalScore: 8,
      sources: [{ score: 8, source: 'static:api.example.com', reason: 'trusted API' }],
      allowed: true, // 8 >= -6 (minScore)
    });
  });

  /**
   * Test: Threat feed signal aggregation
   *
   * When multiple threat feed signals are present, the engine:
   * 1. Maps each signal to a score based on feed and category
   * 2. Uses the WORST (lowest) score as the final score
   *
   * This ensures that even one serious threat signal blocks the URL.
   *
   * Score mappings (examples):
   * - URLhaus "online" (active malware): -10
   * - URLhaus "offline" (previously active): -7
   * - Spamhaus "abused_redirector": -4
   */
  it('maps URLhaus and Spamhaus feed signals to scores and picks worst score', () => {
    const result = calculateScore('https://unknown.example', baseConfig, {
      signals: [
        { feed: 'urlhaus', category: 'offline', reason: 'urlhaus offline' },
        { feed: 'spamhaus', category: 'abused_redirector', reason: 'spamhaus dbl' },
      ],
    });

    expect(result).toEqual({
      finalScore: -7, // Worst of -7 (URLhaus offline) and -4 (Spamhaus redirector)
      sources: [
        { score: -7, source: 'urlhaus:offline', reason: 'urlhaus offline' },
        { score: -4, source: 'spamhaus:abused_redirector', reason: 'spamhaus dbl' },
      ],
      allowed: false, // -7 < -6 (minScore), so blocked
    });
  });

  /**
   * Test: Spamhaus abused_legit category handling
   *
   * The "abused_legit" category indicates a legitimate site being abused
   * (e.g., phishing hosted on a compromised legitimate site).
   * These get a score of -6, which is at the threshold.
   *
   * This allows slightly more lenient treatment than dedicated malware sites.
   */
  it('supports wildcard Spamhaus abused_legit categories', () => {
    const result = calculateScore('https://unknown.example', baseConfig, {
      signals: [{ feed: 'spamhaus', category: 'abused_legit_phishing', reason: 'legit abused' }],
    });

    expect(result).toEqual({
      finalScore: -6,
      sources: [{ score: -6, source: 'spamhaus:abused_legit_phishing', reason: 'legit abused' }],
      allowed: true, // -6 >= -6 (minScore), so barely allowed
    });
  });

  /**
   * Test: Fail-closed mode when threat feed is unavailable
   *
   * When threat feeds are configured in "fail-closed" mode and the feed
   * lookup fails (timeout, network error, API error), the URL is blocked
   * with the worst possible score (-10).
   *
   * This is the paranoid/high-security option. For less critical use cases,
   * "fail-open" mode allows URLs when feeds are unavailable.
   */
  it('blocks when threat feed is unavailable in fail-closed mode', () => {
    const config: UrlGuardConfig = {
      ...baseConfig,
      threatFeeds: {
        urlhaus: true,
        mode: 'fail-closed', // Block if feed lookup fails
      },
    };

    const result = calculateScore('https://unknown.example', config, {
      unavailable: true,
      reason: 'urlhaus lookup failed (503)',
    });

    expect(result).toEqual({
      finalScore: -10,
      sources: [
        {
          score: -10,
          source: 'threat-feed-unavailable',
          reason: 'urlhaus lookup failed (503)',
        },
      ],
      allowed: false,
    });
  });
});
