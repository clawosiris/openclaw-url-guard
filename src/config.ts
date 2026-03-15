import { existsSync, realpathSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { PRESETS, resolveAllowlist, resolveBlocklist } from './lists/presets';
import type {
  UrlGuardConfig,
  UrlGuardConfigInput,
  WorkspacePolicyOverride,
  WorkspacePolicyOverrideInput,
} from './types';

export const RECOMMENDED_ALLOWLIST = PRESETS.minimal;

const DEFAULT_CONFIG: UrlGuardConfig = {
  mode: 'allowlist',
  allowlist: [],
  blocklist: [],
  blockPrivateIps: true,
  ssrf: {
    validateDns: true,
    dnsTimeoutMs: 5000,
    validateRedirects: true,
    maxRedirects: 10,
    allowProtocolDowngrade: false,
  },
  threatFeeds: {
    urlhaus: false,
    mode: 'fail-open',
  },
  scoring: {
    enabled: false,
    defaultScore: 0,
    minScore: -6,
    rules: [],
    feedScores: {
      urlhaus: {
        online: -10,
        offline: -7,
      },
      spamhaus: {
        botnet_cc: -10,
        phishing_domain: -10,
        spammer_domain: -8,
        'abused_legit_*': -6,
        abused_redirector: -4,
      },
    },
  },
  logging: {
    enabled: false,
    logBlocked: true,
    verboseErrors: false,
  },
};

export const configSchema = {
  type: 'object',
  additionalProperties: false,
  required: [],
  properties: {
    mode: {
      type: 'string',
      enum: ['allowlist', 'blocklist', 'hybrid'],
    },
    allowlist: {
      oneOf: [{ type: 'string' }, { type: 'array', items: { type: 'string' } }],
    },
    blocklist: {
      oneOf: [{ type: 'string' }, { type: 'array', items: { type: 'string' } }],
    },
    blockPrivateIps: {
      type: 'boolean',
    },
    ssrf: {
      type: 'object',
      additionalProperties: false,
      properties: {
        validateDns: { type: 'boolean' },
        dnsTimeoutMs: { type: 'number', minimum: 1 },
        validateRedirects: { type: 'boolean' },
        maxRedirects: { type: 'number', minimum: 0 },
        allowProtocolDowngrade: { type: 'boolean' },
      },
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
    scoring: {
      type: 'object',
      additionalProperties: false,
      properties: {
        enabled: { type: 'boolean' },
        defaultScore: { type: 'number', minimum: -10, maximum: 10 },
        minScore: { type: 'number', minimum: -10, maximum: 10 },
        rules: {
          type: 'array',
          items: {
            type: 'object',
            additionalProperties: false,
            required: ['domain', 'score'],
            properties: {
              domain: { type: 'string' },
              score: { type: 'number', minimum: -10, maximum: 10 },
              reason: { type: 'string' },
            },
          },
        },
        feedScores: {
          type: 'object',
          additionalProperties: false,
          properties: {
            urlhaus: {
              type: 'object',
              additionalProperties: false,
              properties: {
                online: { type: 'number', minimum: -10, maximum: 10 },
                offline: { type: 'number', minimum: -10, maximum: 10 },
              },
            },
            spamhaus: {
              type: 'object',
              additionalProperties: false,
              properties: {
                botnet_cc: { type: 'number', minimum: -10, maximum: 10 },
                phishing_domain: { type: 'number', minimum: -10, maximum: 10 },
                spammer_domain: { type: 'number', minimum: -10, maximum: 10 },
                abused_redirector: { type: 'number', minimum: -10, maximum: 10 },
                'abused_legit_*': { type: 'number', minimum: -10, maximum: 10 },
              },
            },
          },
        },
      },
    },
    logging: {
      type: 'object',
      additionalProperties: false,
      properties: {
        enabled: { type: 'boolean' },
        logBlocked: { type: 'boolean' },
        verboseErrors: { type: 'boolean' },
      },
    },
    workspaces: {
      type: 'object',
      propertyNames: {
        type: 'string',
        pattern: '^/',
      },
      additionalProperties: {
        type: 'object',
        additionalProperties: false,
        properties: {
          allowlist: {
            oneOf: [{ type: 'string' }, { type: 'array', items: { type: 'string' } }],
          },
          blocklist: {
            oneOf: [{ type: 'string' }, { type: 'array', items: { type: 'string' } }],
          },
        },
      },
    },
  },
} as const;

function clampScore(value: number): number {
  if (!Number.isFinite(value)) {
    return 0;
  }

  return Math.max(-10, Math.min(10, Math.round(value)));
}

function normalizePatternList(values: string | string[] | undefined): string[] {
  if (values === undefined) {
    return [];
  }

  const list = typeof values === 'string' ? [values] : values;
  return Array.from(
    new Set(list.map((value) => value.trim().toLowerCase()).filter((value) => value.length > 0))
  );
}

function normalizeWorkspaceOverride(
  workspace: WorkspacePolicyOverrideInput | undefined
): WorkspacePolicyOverride | undefined {
  if (!workspace) {
    return undefined;
  }

  return {
    allowlist: workspace.allowlist ? normalizePatternList(workspace.allowlist) : undefined,
    blocklist: workspace.blocklist ? normalizePatternList(workspace.blocklist) : undefined,
  };
}

export function normalizeWorkspacePath(workspacePath: string): string {
  const resolvedPath = resolve(workspacePath).replace(/\/+$/, '') || '/';

  try {
    return realpathSync(resolvedPath).replace(/\/+$/, '') || '/';
  } catch {
    return resolvedPath;
  }
}

export function validateWorkspaceConfig(
  config: UrlGuardConfigInput | undefined,
  logger?: { warn?: (message: string) => void }
): void {
  const workspaces = config?.workspaces;
  if (!workspaces) {
    return;
  }

  const normalizedPathSources = new Map<string, string>();

  for (const workspacePath of Object.keys(workspaces)) {
    if (!isAbsolute(workspacePath)) {
      throw new Error(`[url-guard] Workspace path must be absolute: ${workspacePath}`);
    }

    const normalizedPath = normalizeWorkspacePath(workspacePath);
    const existingSource = normalizedPathSources.get(normalizedPath);
    if (existingSource) {
      throw new Error(
        `[url-guard] Workspace paths normalize to the same path: ${existingSource}, ${workspacePath} -> ${normalizedPath}`
      );
    }
    normalizedPathSources.set(normalizedPath, workspacePath);

    if (!existsSync(normalizedPath)) {
      logger?.warn?.(
        `[url-guard] Workspace path does not exist; policy will still be configured: ${normalizedPath}`
      );
    }
  }
}

function normalizeGlobalConfig(
  config: UrlGuardConfigInput | undefined,
  logger?: { warn?: (message: string) => void }
): UrlGuardConfig {
  const source = config ?? DEFAULT_CONFIG;
  const defaultScoring = DEFAULT_CONFIG.scoring;
  const sourceScoring = source.scoring;
  const sourceRules = sourceScoring?.rules ?? defaultScoring?.rules ?? [];

  return {
    mode: source.mode ?? DEFAULT_CONFIG.mode,
    allowlist: normalizePatternList(
      resolveAllowlist(source.allowlist ?? DEFAULT_CONFIG.allowlist, logger)
    ),
    blocklist: normalizePatternList(
      resolveBlocklist(source.blocklist ?? DEFAULT_CONFIG.blocklist, logger)
    ),
    blockPrivateIps: source.blockPrivateIps ?? DEFAULT_CONFIG.blockPrivateIps,
    ssrf: {
      validateDns: source.ssrf?.validateDns ?? DEFAULT_CONFIG.ssrf?.validateDns,
      dnsTimeoutMs: Math.max(
        1,
        Math.round(source.ssrf?.dnsTimeoutMs ?? DEFAULT_CONFIG.ssrf?.dnsTimeoutMs ?? 5000)
      ),
      validateRedirects: source.ssrf?.validateRedirects ?? DEFAULT_CONFIG.ssrf?.validateRedirects,
      maxRedirects: Math.max(
        0,
        Math.round(source.ssrf?.maxRedirects ?? DEFAULT_CONFIG.ssrf?.maxRedirects ?? 10)
      ),
      allowProtocolDowngrade:
        source.ssrf?.allowProtocolDowngrade ?? DEFAULT_CONFIG.ssrf?.allowProtocolDowngrade,
    },
    threatFeeds: {
      urlhaus: source.threatFeeds?.urlhaus ?? DEFAULT_CONFIG.threatFeeds?.urlhaus,
      mode: source.threatFeeds?.mode ?? DEFAULT_CONFIG.threatFeeds?.mode,
    },
    scoring: {
      enabled: sourceScoring?.enabled ?? defaultScoring?.enabled,
      defaultScore: clampScore(sourceScoring?.defaultScore ?? defaultScoring?.defaultScore ?? 0),
      minScore: clampScore(sourceScoring?.minScore ?? defaultScoring?.minScore ?? -6),
      rules: sourceRules
        .map((rule) => ({
          domain: rule.domain.trim().toLowerCase(),
          score: clampScore(rule.score),
          reason: rule.reason,
        }))
        .filter((rule) => rule.domain.length > 0),
      feedScores: {
        urlhaus: {
          online: clampScore(
            sourceScoring?.feedScores?.urlhaus?.online ??
              defaultScoring?.feedScores?.urlhaus?.online ??
              -10
          ),
          offline: clampScore(
            sourceScoring?.feedScores?.urlhaus?.offline ??
              defaultScoring?.feedScores?.urlhaus?.offline ??
              -7
          ),
        },
        spamhaus: {
          botnet_cc: clampScore(
            sourceScoring?.feedScores?.spamhaus?.botnet_cc ??
              defaultScoring?.feedScores?.spamhaus?.botnet_cc ??
              -10
          ),
          phishing_domain: clampScore(
            sourceScoring?.feedScores?.spamhaus?.phishing_domain ??
              defaultScoring?.feedScores?.spamhaus?.phishing_domain ??
              -10
          ),
          spammer_domain: clampScore(
            sourceScoring?.feedScores?.spamhaus?.spammer_domain ??
              defaultScoring?.feedScores?.spamhaus?.spammer_domain ??
              -8
          ),
          abused_redirector: clampScore(
            sourceScoring?.feedScores?.spamhaus?.abused_redirector ??
              defaultScoring?.feedScores?.spamhaus?.abused_redirector ??
              -4
          ),
          'abused_legit_*': clampScore(
            sourceScoring?.feedScores?.spamhaus?.['abused_legit_*'] ??
              defaultScoring?.feedScores?.spamhaus?.['abused_legit_*'] ??
              -6
          ),
        },
      },
    },
    logging: {
      enabled: source.logging?.enabled ?? DEFAULT_CONFIG.logging?.enabled,
      logBlocked: source.logging?.logBlocked ?? DEFAULT_CONFIG.logging?.logBlocked,
      verboseErrors: source.logging?.verboseErrors ?? DEFAULT_CONFIG.logging?.verboseErrors,
    },
  };
}

export function mergeWorkspaceConfig(
  globalConfig: UrlGuardConfig,
  workspaceOverride: WorkspacePolicyOverride,
  logger?: { warn?: (message: string) => void }
): UrlGuardConfig {
  const normalizedWorkspace = normalizeWorkspaceOverride(workspaceOverride) ?? {};
  const globalAllowlist = globalConfig.allowlist ?? [];
  const globalBlocklist = globalConfig.blocklist ?? [];
  const mergedAllowlist = normalizedWorkspace.allowlist
    ? globalAllowlist.filter((entry) => normalizedWorkspace.allowlist?.includes(entry))
    : globalAllowlist;

  if (normalizedWorkspace.allowlist && mergedAllowlist.length === 0) {
    logger?.warn?.(
      '[url-guard] Workspace allowlist intersection is empty; workspace will block all allowlist-matched URLs'
    );
  }

  return {
    ...globalConfig,
    allowlist: mergedAllowlist,
    blocklist: Array.from(new Set([...globalBlocklist, ...(normalizedWorkspace.blocklist ?? [])])),
  };
}

export function normalizeConfig(
  config: UrlGuardConfigInput | undefined,
  logger?: { warn?: (message: string) => void }
): UrlGuardConfig {
  validateWorkspaceConfig(config, logger);

  const normalizedConfig = normalizeGlobalConfig(config, logger);
  const workspaces = config?.workspaces;

  if (!workspaces) {
    return normalizedConfig;
  }

  const normalizedWorkspaces = Object.fromEntries(
    Object.entries(workspaces).map(([workspacePath, workspaceConfig]) => [
      normalizeWorkspacePath(workspacePath),
      normalizeWorkspaceOverride(workspaceConfig) ?? {},
    ])
  );

  return {
    ...normalizedConfig,
    workspaces: normalizedWorkspaces,
  };
}
