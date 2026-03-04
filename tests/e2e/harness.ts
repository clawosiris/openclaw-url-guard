import { vi } from 'vitest';
import plugin from '../../src';
import type { ToolContext, ToolDefinition, UrlGuardConfig } from '../../src/types';

export interface E2ETestContext {
  ctx: ToolContext;
  invokeMock: ReturnType<typeof vi.fn>;
  logger: {
    debug: ReturnType<typeof vi.fn>;
    info: ReturnType<typeof vi.fn>;
    warn: ReturnType<typeof vi.fn>;
  };
}

interface CreateTestContextOptions {
  webFetchResult?: unknown;
  webSearchResult?: unknown;
}

export function createTestContext(
  config: UrlGuardConfig,
  options: CreateTestContextOptions = {}
): E2ETestContext {
  const logger = {
    debug: vi.fn(),
    info: vi.fn(),
    warn: vi.fn(),
  };

  const invokeMock = vi.fn(async (name: string, params: unknown) => {
    if (name === 'web_fetch') {
      return options.webFetchResult ?? { ok: true, params };
    }

    if (name === 'web_search') {
      return options.webSearchResult ?? { results: [] };
    }

    throw new Error(`Unexpected native tool call: ${name}`);
  });

  return {
    ctx: {
      config,
      runtime: {
        tools: {
          invoke: invokeMock,
        },
      },
      logger,
    },
    invokeMock,
    logger,
  };
}

function getToolByName(name: string): ToolDefinition {
  const tool = plugin.tools.find((candidate) => candidate.name === name);
  if (!tool) {
    throw new Error(`Unknown plugin tool: ${name}`);
  }

  return tool;
}

export async function invokeTools(
  toolName: string,
  params: Record<string, unknown>,
  testContext: E2ETestContext
): Promise<unknown> {
  const tool = getToolByName(toolName);
  return tool.handler(params, testContext.ctx);
}
