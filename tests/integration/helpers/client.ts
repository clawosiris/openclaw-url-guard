/**
 * @file integration/helpers/client.ts
 * @description HTTP client helpers for integration tests.
 *
 * This module provides functions to call OpenClaw gateway tools and
 * normalize the responses for test assertions.
 *
 * Design Goals:
 * - Abstract away API endpoint variations
 * - Provide consistent response format for assertions
 * - Handle both success and blocked responses uniformly
 *
 * The client tries multiple endpoint patterns because OpenClaw's
 * tool invocation API may vary across versions.
 */

/**
 * Raw response from a tool call API request.
 */
export interface ToolCallResponse {
  /** HTTP status code */
  status: number;
  /** Parsed response body */
  body: unknown;
}

/**
 * Normalized result for fetch/search calls.
 * Provides a consistent interface for test assertions.
 */
export interface NormalizedFetchResult {
  /** Whether the URL was blocked by policy */
  blocked: boolean;
  /** Reason for blocking (if blocked) */
  reason?: string;
  /** The URL that was requested */
  url: string;
  /** Which policy triggered the block (e.g., 'allowlist', 'blocklist') */
  policy?: string;
  /** Raw API response for debugging */
  raw: ToolCallResponse;
}

/**
 * Endpoint attempt configuration.
 * Different OpenClaw versions may use different API paths.
 */
interface EndpointAttempt {
  /** API endpoint path */
  path: string;
  /** Request payload */
  payload: Record<string, unknown>;
}

/**
 * Extract error message from a response payload.
 *
 * Handles various response formats:
 * - { error: "message" }
 * - { error: { message: "..." } }
 * - { message: "..." }
 * - { blockReason: "..." }
 *
 * @param payload - Response body to extract from
 * @returns Error message or null if none found
 */
function getErrorMessage(payload: unknown): string | null {
  if (!payload || typeof payload !== 'object') {
    return null;
  }

  const record = payload as Record<string, unknown>;
  if (typeof record.error === 'string') {
    return record.error;
  }

  if (record.error && typeof record.error === 'object') {
    const nestedMessage = (record.error as Record<string, unknown>).message;
    if (typeof nestedMessage === 'string') {
      return nestedMessage;
    }
  }

  if (typeof record.message === 'string') {
    return record.message;
  }

  // Check for blockReason from hook
  if (typeof record.blockReason === 'string') {
    return record.blockReason;
  }

  return null;
}

/**
 * Make a POST request with JSON body.
 *
 * @param baseUrl - Gateway base URL
 * @param attempt - Endpoint configuration
 * @returns Parsed response
 */
async function postJson(baseUrl: string, attempt: EndpointAttempt): Promise<ToolCallResponse> {
  const response = await fetch(`${baseUrl}${attempt.path}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
    },
    body: JSON.stringify(attempt.payload),
  });

  let body: unknown = null;
  try {
    body = await response.json();
  } catch {
    body = await response.text();
  }

  return {
    status: response.status,
    body,
  };
}

/**
 * Call a tool via the gateway API.
 *
 * Tries multiple endpoint patterns to handle API variations.
 * Returns the first successful response (or last error response).
 *
 * @param baseUrl - Gateway base URL
 * @param toolName - Name of the tool to invoke
 * @param params - Tool parameters
 * @returns API response
 */
export async function callTool(
  baseUrl: string,
  toolName: string,
  params: Record<string, unknown>
): Promise<ToolCallResponse> {
  const configuredPath = process.env.OPENCLAW_TOOL_PATH;

  // Try multiple endpoint patterns
  const attempts: EndpointAttempt[] = configuredPath
    ? [{ path: configuredPath, payload: { tool: toolName, params } }]
    : [
        { path: '/tools/call', payload: { tool: toolName, params } },
        { path: '/v1/tools/call', payload: { tool: toolName, params } },
        { path: '/v1/tools/call', payload: { name: toolName, arguments: params } },
        { path: '/v1/tool/call', payload: { tool: toolName, params } },
      ];

  let lastResponse: ToolCallResponse | null = null;
  for (const attempt of attempts) {
    const response = await postJson(baseUrl, attempt);
    lastResponse = response;

    const errorMessage = getErrorMessage(response.body);
    if (
      response.status < 400 ||
      (errorMessage && !errorMessage.toLowerCase().includes('not found'))
    ) {
      console.debug('[url-guard] Tool call succeeded via endpoint:', attempt.path);
      return response;
    }
  }

  if (!lastResponse) {
    throw new Error('No tool call attempts were made');
  }

  return lastResponse;
}

/**
 * Extract the result body from a tool response.
 *
 * Handles wrapper formats:
 * - { result: {...} }
 * - { data: {...} }
 * - Direct object
 *
 * @param payload - Response body
 * @returns Extracted result object
 */
function extractResultBody(payload: unknown): Record<string, unknown> | null {
  if (!payload || typeof payload !== 'object') {
    return null;
  }

  const record = payload as Record<string, unknown>;

  if (record.result && typeof record.result === 'object') {
    return record.result as Record<string, unknown>;
  }

  if (record.data && typeof record.data === 'object') {
    return record.data as Record<string, unknown>;
  }

  return record;
}

/**
 * Determine if a response indicates the tool call was blocked.
 *
 * Checks for:
 * - Explicit blocked: true field
 * - Error messages containing block-related keywords
 * - HTTP 403 Forbidden status
 *
 * @param raw - Raw tool response
 * @returns Block status and reason
 */
function isBlockedByHook(raw: ToolCallResponse): { blocked: boolean; reason?: string } {
  const result = extractResultBody(raw.body);
  const errorMessage = getErrorMessage(raw.body);

  // Check for explicit block indicators
  if (result?.blocked === true) {
    return { blocked: true, reason: result.reason as string | undefined };
  }

  // Check error message for block-related keywords
  if (errorMessage) {
    const lower = errorMessage.toLowerCase();
    if (
      lower.includes('blocked') ||
      lower.includes('not in allowlist') ||
      lower.includes('blocklist') ||
      lower.includes('policy') ||
      lower.includes('url guard') ||
      lower.includes('threat feed')
    ) {
      return { blocked: true, reason: errorMessage };
    }
  }

  // HTTP 403 often indicates blocked
  if (raw.status === 403) {
    return { blocked: true, reason: errorMessage ?? 'Forbidden' };
  }

  return { blocked: false };
}

/**
 * Call web_fetch through the OpenClaw gateway.
 *
 * With the url-guard plugin installed, this will be intercepted
 * by the before_tool_call hook and validated against policy.
 *
 * @param baseUrl - Gateway base URL
 * @param url - URL to fetch
 * @returns Normalized result with block status
 */
export async function callWebFetch(baseUrl: string, url: string): Promise<NormalizedFetchResult> {
  const raw = await callTool(baseUrl, 'web_fetch', { url });
  const blockCheck = isBlockedByHook(raw);

  return {
    blocked: blockCheck.blocked,
    reason: blockCheck.reason,
    url,
    raw,
  };
}

/**
 * Call web_search through the OpenClaw gateway.
 *
 * With the url-guard plugin, web_search is also intercepted.
 * Note that web_search uses 'query' parameter, not 'url'.
 *
 * @param baseUrl - Gateway base URL
 * @param query - Search query
 * @returns Normalized result
 */
export async function callWebSearch(
  baseUrl: string,
  query: string
): Promise<NormalizedFetchResult> {
  const raw = await callTool(baseUrl, 'web_search', { query });
  const blockCheck = isBlockedByHook(raw);

  return {
    blocked: blockCheck.blocked,
    reason: blockCheck.reason,
    url: query,
    raw,
  };
}

/**
 * Call safe_web_fetch through the OpenClaw gateway.
 *
 * @deprecated Use callWebFetch instead. The hook-based approach
 * intercepts web_fetch directly, making safe_web_fetch redundant
 * for testing. This alias exists for backward compatibility.
 */
export async function callSafeWebFetch(
  baseUrl: string,
  url: string
): Promise<NormalizedFetchResult> {
  return callWebFetch(baseUrl, url);
}

/**
 * Check if the gateway health endpoint responds.
 *
 * @param baseUrl - Gateway base URL
 * @returns true if healthy
 */
export async function checkHealth(baseUrl: string): Promise<boolean> {
  const healthPath = process.env.OPENCLAW_HEALTH_PATH ?? '/health';

  try {
    const response = await fetch(`${baseUrl}${healthPath}`);
    return response.status === 200;
  } catch {
    return false;
  }
}
