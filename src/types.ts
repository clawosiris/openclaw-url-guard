export type UrlGuardMode = 'allowlist' | 'blocklist' | 'hybrid';
export type ThreatFeedMode = 'fail-open' | 'fail-closed';
export type TrustScore =
  | -10
  | -9
  | -8
  | -7
  | -6
  | -5
  | -4
  | -3
  | -2
  | -1
  | 0
  | 1
  | 2
  | 3
  | 4
  | 5
  | 6
  | 7
  | 8
  | 9
  | 10;

export interface ScoreSource {
  score: number;
  source: string;
  reason?: string;
}

export interface ScoringRule {
  domain: string;
  score: number;
  reason?: string;
}

export interface ScoringFeedScores {
  urlhaus?: {
    online?: number;
    offline?: number;
  };
  spamhaus?: {
    botnet_cc?: number;
    phishing_domain?: number;
    spammer_domain?: number;
    abused_redirector?: number;
    'abused_legit_*'?: number;
  };
}

export interface ScoringConfig {
  enabled?: boolean;
  defaultScore?: number;
  minScore?: number;
  rules?: ScoringRule[];
  feedScores?: ScoringFeedScores;
}

export interface FeedSignal {
  feed: 'urlhaus' | 'spamhaus';
  category: string;
  reason?: string;
}

export interface FeedResults {
  signals?: FeedSignal[];
  unavailable?: boolean;
  reason?: string;
}

export interface ScoreResult {
  finalScore: number;
  sources: ScoreSource[];
  allowed: boolean;
}

export interface ThreatFeedsConfig {
  urlhaus?: boolean;
  mode?: ThreatFeedMode;
}

export interface LoggingConfig {
  enabled?: boolean;
  logBlocked?: boolean;
  verboseErrors?: boolean;
}

export interface SsrfConfig {
  validateDns?: boolean;
  dnsTimeoutMs?: number;
  validateRedirects?: boolean;
  maxRedirects?: number;
  allowProtocolDowngrade?: boolean;
}

export interface WorkspacePolicyOverride {
  allowlist?: string[];
  blocklist?: string[];
}

export type PatternListInput = string | string[];

export interface WorkspacePolicyOverrideInput {
  allowlist?: PatternListInput;
  blocklist?: PatternListInput;
}

export interface UrlGuardConfig {
  mode: UrlGuardMode;
  allowlist?: string[];
  blocklist?: string[];
  blockPrivateIps?: boolean;
  ssrf?: SsrfConfig;
  threatFeeds?: ThreatFeedsConfig;
  scoring?: ScoringConfig;
  logging?: LoggingConfig;
  workspaces?: Record<string, WorkspacePolicyOverride>;
}

export interface UrlGuardConfigInput {
  mode?: UrlGuardMode;
  allowlist?: PatternListInput;
  blocklist?: PatternListInput;
  blockPrivateIps?: boolean;
  ssrf?: SsrfConfig;
  threatFeeds?: ThreatFeedsConfig;
  scoring?: ScoringConfig;
  logging?: LoggingConfig;
  workspaces?: Record<string, WorkspacePolicyOverrideInput>;
}

export interface BeforeToolCallContext {
  agentId?: string;
  sessionKey?: string;
  sessionId?: string;
  runId?: string;
  toolCallId?: string;
  workspacePath?: string;
}

export interface WebFetchParams {
  [key: string]: unknown;
  url: string;
}

export interface WebSearchParams {
  [key: string]: unknown;
}

export interface RuntimeTools {
  invoke<T = unknown>(name: string, params: unknown): Promise<T>;
}

export interface ToolContext {
  config?: UrlGuardConfig;
  runtime: {
    tools: RuntimeTools;
  };
  logger?: {
    debug?: (message: string, data?: Record<string, unknown>) => void;
    info?: (message: string, data?: Record<string, unknown>) => void;
    warn?: (message: string, data?: Record<string, unknown>) => void;
  };
}

export interface ToolDefinition {
  name: string;
  description: string;
  parameters: Record<string, unknown>;
  handler: (params: Record<string, unknown>, ctx: ToolContext) => Promise<unknown>;
}

export interface PluginDefinition {
  name: string;
  version: string;
  tools: ToolDefinition[];
  configSchema: Record<string, unknown>;
}
