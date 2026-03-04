import type { UrlGuardConfig } from './types';

export const RECOMMENDED_ALLOWLIST = [
  'docs.python.org',
  'developer.mozilla.org',
  'en.wikipedia.org',
  'github.com',
  'stackoverflow.com',
] as const;

const DEFAULT_CONFIG: UrlGuardConfig = {
  mode: 'allowlist',
  allowlist: [],
  blocklist: [],
  threatFeeds: {
    urlhaus: false,
    mode: 'fail-open',
  },
  logging: {
    enabled: false,
    logBlocked: true,
  },
};

export const configSchema = {
  type: 'object',
  additionalProperties: false,
  required: ['mode'],
  properties: {
    mode: {
      type: 'string',
      enum: ['allowlist', 'blocklist', 'hybrid'],
    },
    allowlist: {
      type: 'array',
      items: { type: 'string' },
    },
    blocklist: {
      type: 'array',
      items: { type: 'string' },
    },
    threatFeeds: {
      type: 'object',
      additionalProperties: false,
      properties: {
        urlhaus: { type: 'boolean' },
        mode: {
          type: 'string',
          enum: ['fail-open', 'fail-closed'],
        },
      },
    },
    logging: {
      type: 'object',
      additionalProperties: false,
      properties: {
        enabled: { type: 'boolean' },
        logBlocked: { type: 'boolean' },
      },
    },
  },
} as const;

function normalizePatternList(values: string[] | undefined): string[] {
  if (!values) {
    return [];
  }

  return Array.from(
    new Set(values.map((value) => value.trim().toLowerCase()).filter((value) => value.length > 0))
  );
}

export function normalizeConfig(config: UrlGuardConfig | undefined): UrlGuardConfig {
  const source = config ?? DEFAULT_CONFIG;

  return {
    mode: source.mode ?? DEFAULT_CONFIG.mode,
    allowlist: normalizePatternList(source.allowlist ?? DEFAULT_CONFIG.allowlist),
    blocklist: normalizePatternList(source.blocklist ?? DEFAULT_CONFIG.blocklist),
    threatFeeds: {
      urlhaus: source.threatFeeds?.urlhaus ?? DEFAULT_CONFIG.threatFeeds?.urlhaus,
      mode: source.threatFeeds?.mode ?? DEFAULT_CONFIG.threatFeeds?.mode,
    },
    logging: {
      enabled: source.logging?.enabled ?? DEFAULT_CONFIG.logging?.enabled,
      logBlocked: source.logging?.logBlocked ?? DEFAULT_CONFIG.logging?.logBlocked,
    },
  };
}
