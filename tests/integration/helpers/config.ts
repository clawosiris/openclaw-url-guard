import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { UrlGuardConfig } from '../../../src/types';

export interface GeneratedGatewayConfig {
  filePath: string;
  cleanup: () => Promise<void>;
}

interface GatewayConfigFileOptions {
  pluginConfig: UrlGuardConfig;
  port: number;
  host?: string;
  /** Tools to deny at gateway level (for bypass protection testing) */
  toolsDeny?: string[];
}

function yamlScalar(value: string | number | boolean): string {
  if (typeof value === 'string') {
    return `"${value.replaceAll('"', '\\"')}"`;
  }

  return String(value);
}

function yamlValue(value: unknown, indent: number): string {
  const childIndentText = ' '.repeat(indent + 2);

  if (Array.isArray(value)) {
    if (value.length === 0) {
      return '[]';
    }

    return `\n${value
      .map((entry) => {
        if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
          return `${childIndentText}- ${yamlValue(entry, indent + 4).trimStart()}`;
        }

        return `${childIndentText}- ${yamlValue(entry, indent + 2)}`;
      })
      .join('\n')}`;
  }

  if (value && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length === 0) {
      return '{}';
    }

    return `\n${entries
      .map(([key, nested]) => `${childIndentText}${key}: ${yamlValue(nested, indent + 2)}`)
      .join('\n')}`;
  }

  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    return yamlScalar(value);
  }

  return 'null';
}

export async function generateGatewayConfigFile(
  options: GatewayConfigFileOptions
): Promise<GeneratedGatewayConfig> {
  const host = options.host ?? '127.0.0.1';
  const tempDir = await mkdtemp(join(tmpdir(), 'openclaw-integration-'));
  const filePath = join(tempDir, 'config.yaml');

  const pluginName = process.env.OPENCLAW_PLUGIN_NAME ?? '@llnvd/openclaw-url-guard';
  const pluginPath = process.env.OPENCLAW_PLUGIN_PATH;

  const configObject: Record<string, unknown> = {
    server: {
      host,
      port: options.port,
    },
    plugins: [
      {
        name: pluginName,
        ...(pluginPath ? { path: pluginPath } : {}),
        config: options.pluginConfig,
      },
    ],
    ...(options.toolsDeny && options.toolsDeny.length > 0
      ? { tools: { deny: options.toolsDeny } }
      : {}),
  };

  const yaml = Object.entries(configObject)
    .map(([key, value]) => `${key}: ${yamlValue(value, 0)}`)
    .join('\n');

  await writeFile(filePath, `${yaml}\n`, 'utf8');

  return {
    filePath,
    cleanup: async () => {
      await rm(tempDir, { recursive: true, force: true });
    },
  };
}
