import { describe, expect, it } from 'vitest';
import { calculateScore } from '../src/scoring/engine';
import type { UrlGuardConfig } from '../src/types';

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
  it('uses default score when no rules or feed signals match', () => {
    const result = calculateScore('https://unknown.example/path', baseConfig);

    expect(result).toEqual({
      finalScore: 0,
      sources: [{ score: 0, source: 'default-score' }],
      allowed: true,
    });
  });

  it('uses the most specific static rule and ignores feed scores', () => {
    const config: UrlGuardConfig = {
      ...baseConfig,
      scoring: {
        ...baseConfig.scoring,
        rules: [
          { domain: '*.example.com', score: -4, reason: 'wildcard rule' },
          { domain: 'api.example.com', score: 8, reason: 'trusted API' },
        ],
      },
    };

    const result = calculateScore('https://api.example.com/v1', config, {
      signals: [{ feed: 'urlhaus', category: 'online', reason: 'urlhaus online' }],
    });

    expect(result).toEqual({
      finalScore: 8,
      sources: [{ score: 8, source: 'static:api.example.com', reason: 'trusted API' }],
      allowed: true,
    });
  });

  it('maps URLhaus and Spamhaus feed signals to scores and picks worst score', () => {
    const result = calculateScore('https://unknown.example', baseConfig, {
      signals: [
        { feed: 'urlhaus', category: 'offline', reason: 'urlhaus offline' },
        { feed: 'spamhaus', category: 'abused_redirector', reason: 'spamhaus dbl' },
      ],
    });

    expect(result).toEqual({
      finalScore: -7,
      sources: [
        { score: -7, source: 'urlhaus:offline', reason: 'urlhaus offline' },
        { score: -4, source: 'spamhaus:abused_redirector', reason: 'spamhaus dbl' },
      ],
      allowed: false,
    });
  });

  it('supports wildcard Spamhaus abused_legit categories', () => {
    const result = calculateScore('https://unknown.example', baseConfig, {
      signals: [{ feed: 'spamhaus', category: 'abused_legit_phishing', reason: 'legit abused' }],
    });

    expect(result).toEqual({
      finalScore: -6,
      sources: [{ score: -6, source: 'spamhaus:abused_legit_phishing', reason: 'legit abused' }],
      allowed: true,
    });
  });

  it('blocks when threat feed is unavailable in fail-closed mode', () => {
    const config: UrlGuardConfig = {
      ...baseConfig,
      threatFeeds: {
        urlhaus: true,
        mode: 'fail-closed',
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
