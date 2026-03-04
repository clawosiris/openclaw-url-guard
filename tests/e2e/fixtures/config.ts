import type { UrlGuardConfig } from '../../../src/types';

export const scoringEnabledConfig: UrlGuardConfig = {
  mode: 'hybrid',
  allowlist: ['github.com', 'docs.python.org', 'suspicious.test', 'risky.test'],
  blocklist: ['blocked.test'],
  threatFeeds: {
    urlhaus: true,
    mode: 'fail-open',
  },
  scoring: {
    enabled: true,
    defaultScore: 0,
    minScore: -6,
    rules: [
      { domain: 'github.com', score: 10, reason: 'trusted source' },
      { domain: 'docs.python.org', score: 8, reason: 'trusted docs' },
      { domain: 'suspicious.test', score: -4, reason: 'watchlist' },
      { domain: 'risky.test', score: -8, reason: 'known-risk' },
    ],
  },
  logging: {
    enabled: true,
    logBlocked: true,
  },
};

export const scoringDisabledConfig: UrlGuardConfig = {
  mode: 'allowlist',
  allowlist: ['github.com', 'docs.python.org'],
  blocklist: [],
  threatFeeds: {
    urlhaus: false,
    mode: 'fail-open',
  },
  scoring: {
    enabled: false,
  },
  logging: {
    enabled: true,
    logBlocked: true,
  },
};

export const hybridModeConfig: UrlGuardConfig = {
  mode: 'hybrid',
  allowlist: ['github.com', 'docs.python.org', 'blocked.test'],
  blocklist: ['blocked.test'],
  threatFeeds: {
    urlhaus: false,
    mode: 'fail-open',
  },
  scoring: {
    enabled: false,
  },
  logging: {
    enabled: true,
    logBlocked: true,
  },
};
