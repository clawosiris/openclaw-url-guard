/**
 * @file integration/helpers/gateway.ts
 * @description Gateway lifecycle management for integration tests.
 *
 * This module provides helpers to:
 * 1. Create an isolated OpenClaw profile
 * 2. Install the plugin via `openclaw plugins install`
 * 3. Start an OpenClaw gateway subprocess with custom config
 * 4. Wait for the gateway to become healthy
 * 5. Stop the gateway and clean up resources
 *
 * Design Principles:
 * - Isolation: Each test suite gets its own profile via --profile
 * - Real install: Uses `openclaw plugins install` for realistic testing
 * - Cleanup: Resources are cleaned up even on test failure
 * - Port management: Uses dynamic ports to avoid conflicts
 * - Process tracking: Tracks spawned processes for emergency cleanup
 */

import { mkdir, rm, writeFile } from 'node:fs/promises';
import { spawn, spawnSync, execSync } from 'node:child_process';
import { createServer } from 'node:net';
import { join } from 'node:path';
import type { ChildProcess } from 'node:child_process';
import type { UrlGuardConfig } from '../../../src/types';

/** Maximum time to wait for gateway to become healthy */
const GATEWAY_START_TIMEOUT_MS = 30_000;

/** Track all spawned processes for emergency cleanup */
const trackedProcesses = new Set<ChildProcess>();

/**
 * Gateway instance interface returned by startGateway().
 */
export interface GatewayInstance {
  /** Base URL for API requests (e.g., http://127.0.0.1:12345) */
  baseUrl: string;
  /** Port the gateway is listening on */
  port: number;
  /** Profile name for this instance */
  profileName: string;
  /** Get accumulated stdout/stderr logs */
  getLogs: () => string;
  /** Stop the gateway and clean up resources */
  stop: () => Promise<void>;
}

/**
 * Sleep for the specified duration.
 */
function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Find an available port for the gateway to listen on.
 */
async function findFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();

    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (!address || typeof address === 'string') {
        server.close(() => reject(new Error('Unable to determine free port')));
        return;
      }

      const { port } = address;
      server.close((error) => {
        if (error) {
          reject(error);
          return;
        }

        resolve(port);
      });
    });
  });
}

/**
 * Poll the gateway health endpoint until it responds.
 */
async function waitForHealthy(baseUrl: string, timeoutMs: number): Promise<void> {
  const startedAt = Date.now();
  let attempt = 0;

  while (Date.now() - startedAt < timeoutMs) {
    try {
      const response = await fetch(`${baseUrl}/health`);
      if (response.status === 200) {
        return;
      }
    } catch {
      // retry until timeout
    }

    // Exponential backoff: 100ms, 200ms, 400ms, ... up to 2s
    const backoff = Math.min(100 * 2 ** attempt, 2_000);
    attempt += 1;
    await sleep(backoff);
  }

  throw new Error(`Gateway health check timed out after ${timeoutMs}ms`);
}

/**
 * Check if the openclaw binary is available in PATH.
 */
export function hasOpenClawBinary(): boolean {
  const probe = spawnSync('openclaw', ['--version'], { stdio: 'ignore' });
  return probe.status === 0;
}

/**
 * Stop a gateway process gracefully.
 */
async function stopProcess(processRef: ChildProcess): Promise<void> {
  if (processRef.killed || processRef.exitCode !== null) {
    return;
  }

  processRef.kill('SIGTERM');

  await Promise.race([
    new Promise<void>((resolve) => {
      processRef.once('exit', () => resolve());
    }),
    sleep(2_000).then(() => {
      if (processRef.exitCode === null && !processRef.killed) {
        processRef.kill('SIGKILL');
      }
    }),
  ]);
}

/**
 * Emergency cleanup: Kill all tracked processes.
 */
function cleanupTrackedProcesses(): void {
  for (const processRef of trackedProcesses) {
    if (processRef.exitCode === null && !processRef.killed) {
      processRef.kill('SIGKILL');
    }
  }
}

// Register emergency cleanup handlers
process.once('exit', cleanupTrackedProcesses);
process.once('SIGINT', cleanupTrackedProcesses);
process.once('SIGTERM', cleanupTrackedProcesses);

/**
 * Options for starting a gateway.
 */
export interface StartGatewayOptions extends UrlGuardConfig {
  /** Tools to deny at gateway level (for bypass protection testing) */
  toolsDeny?: string[];
  /**
   * Plugin source: 'npm' installs from npm registry, 'local' uses plugins.load.paths.
   * Default: 'local' for faster iteration during development.
   * Set INTEGRATION_TEST_NPM=true to test npm install flow.
   */
  pluginSource?: 'npm' | 'local';
}

/**
 * Generate a unique profile name for test isolation.
 */
function generateProfileName(): string {
  return `urlguard-test-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

/**
 * Install the plugin via openclaw plugins install.
 */
function installPluginViaNpm(profileName: string, pluginSpec: string): void {
  try {
    execSync(`openclaw --profile ${profileName} plugins install ${pluginSpec}`, {
      stdio: 'pipe',
      timeout: 60_000,
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`Failed to install plugin ${pluginSpec}: ${message}`);
  }
}

/**
 * Start an OpenClaw gateway with the specified plugin configuration.
 *
 * This function:
 * 1. Finds an available port
 * 2. Creates an isolated profile directory with custom config
 * 3. Optionally installs the plugin via npm
 * 4. Spawns the openclaw gateway subprocess using that profile
 * 5. Waits for the health endpoint to respond
 * 6. Returns an interface for interacting with the gateway
 */
export async function startGateway(options: StartGatewayOptions): Promise<GatewayInstance> {
  // Check prerequisites
  if (!hasOpenClawBinary()) {
    throw new Error(
      'OpenClaw binary not found in PATH. Install openclaw or skip integration tests.'
    );
  }

  const { toolsDeny, pluginSource: explicitSource, ...pluginConfig } = options;

  // Determine plugin source: explicit > env var > default to local
  const useNpm = explicitSource === 'npm' || process.env.INTEGRATION_TEST_NPM === 'true';

  // Find available port
  const port = await findFreePort();
  const host = '127.0.0.1';
  const baseUrl = `http://${host}:${port}`;

  // Create isolated profile using OpenClaw's --profile mechanism
  // Profile directories are created at ~/.openclaw-<profileName>
  const profileName = generateProfileName();
  const homeDir = process.env.HOME ?? '/tmp';
  const profileDir = join(homeDir, `.openclaw-${profileName}`);
  await mkdir(profileDir, { recursive: true });

  // Create minimal workspace structure
  const workspaceDir = join(profileDir, 'workspace');
  await mkdir(workspaceDir, { recursive: true });

  // Build plugins config based on source
  let pluginsConfig: Record<string, unknown>;

  if (useNpm) {
    // For npm install, create minimal config first, then install
    pluginsConfig = {
      entries: {
        'openclaw-url-guard': {
          enabled: true,
          config: pluginConfig,
        },
      },
    };
  } else {
    // For local development, use plugins.load.paths
    const pluginSourceDir = process.env.OPENCLAW_PLUGIN_PATH ?? process.cwd();
    pluginsConfig = {
      load: {
        paths: [pluginSourceDir],
      },
      allow: ['openclaw-url-guard'],
      entries: {
        'openclaw-url-guard': {
          enabled: true,
          config: pluginConfig,
        },
      },
    };
  }

  // Generate config file
  const config = {
    gateway: {
      mode: 'local',
      bind: 'loopback',
      port,
    },
    plugins: pluginsConfig,
    ...(toolsDeny && toolsDeny.length > 0 ? { tools: { deny: toolsDeny } } : {}),
  };

  const configPath = join(profileDir, 'openclaw.json');
  await writeFile(configPath, JSON.stringify(config, null, 2), 'utf8');

  // Install plugin via npm if requested
  if (useNpm) {
    const pluginSpec = process.env.OPENCLAW_PLUGIN_NPM_SPEC ?? '@llnvd/openclaw-url-guard';
    installPluginViaNpm(profileName, pluginSpec);

    // Re-write config with plugin config after install (install may modify config)
    const updatedConfig = {
      ...config,
      plugins: {
        ...pluginsConfig,
        entries: {
          'openclaw-url-guard': {
            enabled: true,
            config: pluginConfig,
          },
        },
      },
    };
    await writeFile(configPath, JSON.stringify(updatedConfig, null, 2), 'utf8');
  }

  // Spawn gateway process with isolated profile via --profile flag
  const args = ['--profile', profileName, 'gateway', '--allow-unconfigured'];
  const processRef = spawn('openclaw', args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      ...process.env,
    },
  });

  trackedProcesses.add(processRef);

  // Capture logs for debugging
  const logs: string[] = [];
  processRef.stdout?.on('data', (chunk: Buffer) => {
    logs.push(chunk.toString('utf8'));
  });
  processRef.stderr?.on('data', (chunk: Buffer) => {
    logs.push(chunk.toString('utf8'));
  });

  // Handle early exit (config error, port conflict, etc.)
  const onEarlyExit = new Promise<never>((_, reject) => {
    processRef.once('exit', (code, signal) => {
      reject(
        new Error(
          `Gateway exited before healthy (code=${String(code)}, signal=${String(signal)}):\n${logs.join('')}`
        )
      );
    });
  });

  // Wait for health check
  try {
    await Promise.race([waitForHealthy(baseUrl, GATEWAY_START_TIMEOUT_MS), onEarlyExit]);
  } catch (error) {
    await stopProcess(processRef);
    trackedProcesses.delete(processRef);
    await rm(profileDir, { recursive: true, force: true });
    throw error;
  }

  // Return gateway interface
  return {
    baseUrl,
    port,
    profileName,
    getLogs: () => logs.join(''),
    stop: async () => {
      await stopProcess(processRef);
      trackedProcesses.delete(processRef);
      await rm(profileDir, { recursive: true, force: true });
    },
  };
}
