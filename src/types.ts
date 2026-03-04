export type UrlGuardMode = 'allowlist' | 'blocklist' | 'hybrid';
export type ThreatFeedMode = 'fail-open' | 'fail-closed';

export interface ThreatFeedsConfig {
  urlhaus?: boolean;
  mode?: ThreatFeedMode;
}

export interface LoggingConfig {
  enabled?: boolean;
  logBlocked?: boolean;
}

export interface UrlGuardConfig {
  mode: UrlGuardMode;
  allowlist?: string[];
  blocklist?: string[];
  threatFeeds?: ThreatFeedsConfig;
  logging?: LoggingConfig;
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
