/**
 * @file integration/helpers/config.ts
 * @description Configuration file generation for integration tests.
 *
 * This module generates temporary YAML configuration files for the
 * OpenClaw gateway. The config includes:
 *
 * 1. Server settings (host, port)
 * 2. Plugin configuration (url-guard settings)
 * 3. Optional tools.deny for bypass protection tests
 *
 * Files are created in a temp directory and cleaned up after tests.
 */

import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { UrlGuardConfig } from '../../../src/types';

/**
 * Result of config file generation.
 */
export interface GeneratedGatewayConfig {
  /** Path to the generated config file */
  filePath: string;
  /** Cleanup function to remove temp directory */
  cleanup: () => Promise<void>;
}

/**
 * Options for generating a gateway config file.
 */
interface GatewayConfigFileOptions {
  /** URL Guard plugin configuration */
  pluginConfig: UrlGuardConfig;
  /** Port for the gateway to listen on */
  port: number;
  /** Host for the gateway to bind to (default: 127.0.0.1) */
  host?: string;
  /** Tools to deny at gateway level (for bypass protection testing) */
  toolsDeny?: string[];
}

/**
 * Convert a scalar value to YAML format.
 *
 * Strings are quoted to handle special characters.
 * Numbers and booleans are passed through.
 *
 * @param value - Value to convert
 * @returns YAML representation
 */
function yamlScalar(value: string | number | boolean): string {
  if (typeof value === 'string') {
    // Quote strings and escape internal quotes
    return `"${value.replaceAll('"', '\\"')}"`;
  }

  return String(value);
}

/**
 * Convert a value to YAML format with proper indentation.
 *
 * Handles:
 * - Arrays: YAML list format
 * - Objects: YAML mapping format
 * - Scalars: String/number/boolean
 *
 * @param value - Value to convert
 * @param indent - Current indentation level
 * @returns YAML representation
 */
function yamlValue(value: unknown, indent: number): string {
  const childIndentText = ' '.repeat(indent + 2);

  // Arrays: use YAML list format
  if (Array.isArray(value)) {
    if (value.length === 0) {
      return '[]';
    }

    return `\n${value
      .map((entry) => {
        if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
          // Object in array: inline the first property
          return `${childIndentText}- ${yamlValue(entry, indent + 4).trimStart()}`;
        }

        return `${childIndentText}- ${yamlValue(entry, indent + 2)}`;
      })
      .join('\n')}`;
  }

  // Objects: use YAML mapping format
  if (value && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length === 0) {
      return '{}';
    }

    return `\n${entries
      .map(([key, nested]) => `${childIndentText}${key}: ${yamlValue(nested, indent + 2)}`)
      .join('\n')}`;
  }

  // Scalars: string, number, boolean
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    return yamlScalar(value);
  }

  return 'null';
}

/**
 * Generate a gateway configuration file.
 *
 * Creates a temporary directory, writes the config file, and returns
 * both the file path and a cleanup function.
 *
 * Config structure:
 * ```yaml
 * server:
 *   host: 127.0.0.1
 *   port: 12345
 * plugins:
 *   - name: @llnvd/openclaw-url-guard
 *     config:
 *       mode: allowlist
 *       ...
 * tools:           # Optional, only if toolsDeny provided
 *   deny:
 *     - web_fetch
 * ```
 *
 * @param options - Configuration options
 * @returns Generated config with cleanup function
 */
export async function generateGatewayConfigFile(
  options: GatewayConfigFileOptions
): Promise<GeneratedGatewayConfig> {
  const host = options.host ?? '127.0.0.1';

  // Create temp directory for config file
  const tempDir = await mkdtemp(join(tmpdir(), 'openclaw-integration-'));
  const filePath = join(tempDir, 'config.yaml');

  // Plugin name and path can be overridden via env vars
  const pluginName = process.env.OPENCLAW_PLUGIN_NAME ?? '@llnvd/openclaw-url-guard';
  const pluginPath = process.env.OPENCLAW_PLUGIN_PATH;

  // Build config object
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
    // Only include tools section if toolsDeny is provided
    ...(options.toolsDeny && options.toolsDeny.length > 0
      ? { tools: { deny: options.toolsDeny } }
      : {}),
  };

  // Convert to YAML
  const yaml = Object.entries(configObject)
    .map(([key, value]) => `${key}: ${yamlValue(value, 0)}`)
    .join('\n');

  // Write config file
  await writeFile(filePath, `${yaml}\n`, 'utf8');

  return {
    filePath,
    cleanup: async () => {
      await rm(tempDir, { recursive: true, force: true });
    },
  };
}
