export interface ToolCallResponse {
  status: number;
  body: unknown;
}

export interface NormalizedFetchResult {
  blocked: boolean;
  reason?: string;
  url: string;
  policy?: string;
  raw: ToolCallResponse;
}

interface EndpointAttempt {
  path: string;
  payload: Record<string, unknown>;
}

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

export async function callTool(
  baseUrl: string,
  toolName: string,
  params: Record<string, unknown>
): Promise<ToolCallResponse> {
  const configuredPath = process.env.OPENCLAW_TOOL_PATH;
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
 * Check if the response indicates the tool call was blocked by a hook.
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
 * With url-guard plugin, this will be intercepted by the before_tool_call hook.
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
 * With url-guard plugin, this will be intercepted by the before_tool_call hook.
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
 * @deprecated Use callWebFetch instead. This alias exists for backward compatibility.
 */
export async function callSafeWebFetch(
  baseUrl: string,
  url: string
): Promise<NormalizedFetchResult> {
  return callWebFetch(baseUrl, url);
}

export async function checkHealth(baseUrl: string): Promise<boolean> {
  const healthPath = process.env.OPENCLAW_HEALTH_PATH ?? '/health';

  try {
    const response = await fetch(`${baseUrl}${healthPath}`);
    return response.status === 200;
  } catch {
    return false;
  }
}
