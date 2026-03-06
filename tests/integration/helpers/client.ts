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

export async function callSafeWebFetch(
  baseUrl: string,
  url: string
): Promise<NormalizedFetchResult> {
  const raw = await callTool(baseUrl, 'safe_web_fetch', { url });
  const result = extractResultBody(raw.body);

  const blocked =
    result?.blocked === true ||
    (typeof result?.error === 'string' && result.error.toLowerCase().includes('blocked'));

  const reason =
    typeof result?.reason === 'string'
      ? result.reason
      : typeof result?.error === 'string'
        ? result.error
        : undefined;

  const policy = typeof result?.policy === 'string' ? result.policy : undefined;

  return {
    blocked,
    reason,
    policy,
    url: typeof result?.url === 'string' ? result.url : url,
    raw,
  };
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

/**
 * Attempt to call native web_fetch directly (should fail when tools.deny is configured)
 */
export async function callNativeWebFetch(
  baseUrl: string,
  url: string
): Promise<NormalizedFetchResult> {
  const raw = await callTool(baseUrl, 'web_fetch', { url });

  // Check if the tool was denied/not found
  const errorMessage = getErrorMessage(raw.body);
  const isDenied =
    raw.status >= 400 ||
    (errorMessage &&
      (errorMessage.toLowerCase().includes('denied') ||
        errorMessage.toLowerCase().includes('not found') ||
        errorMessage.toLowerCase().includes('not available') ||
        errorMessage.toLowerCase().includes('unknown tool')));

  return {
    blocked: isDenied ?? false,
    reason: errorMessage ?? undefined,
    url,
    raw,
  };
}
