/**
 * @file integration/helpers/gateway.ts
 * @description Gateway lifecycle management for integration tests.
 *
 * This module provides helpers to:
 * 1. Start an OpenClaw gateway subprocess with custom config
 * 2. Wait for the gateway to become healthy
 * 3. Stop the gateway and clean up resources
 *
 * Design Principles:
 * - Isolation: Each test suite gets its own gateway instance via --profile
 * - Cleanup: Resources are cleaned up even on test failure
 * - Port management: Uses dynamic ports to avoid conflicts
 * - Process tracking: Tracks spawned processes for emergency cleanup
 */

import { mkdir, rm, writeFile } from 'node:fs/promises';
import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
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
}

/**
 * Generate a unique profile name for test isolation.
 */
function generateProfileName(): string {
  return `urlguard-test-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

/**
 * Start an OpenClaw gateway with the specified plugin configuration.
 *
 * This function:
 * 1. Finds an available port
 * 2. Creates an isolated profile directory with custom config
 * 3. Spawns the openclaw gateway subprocess using that profile
 * 4. Waits for the health endpoint to respond
 * 5. Returns an interface for interacting with the gateway
 */
export async function startGateway(options: StartGatewayOptions): Promise<GatewayInstance> {
  // Check prerequisites
  if (!hasOpenClawBinary()) {
    throw new Error(
      'OpenClaw binary not found in PATH. Install openclaw or skip integration tests.'
    );
  }

  const { toolsDeny, ...pluginConfig } = options;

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

  // Get the plugin source directory (where openclaw.plugin.json is)
  const pluginSourceDir = process.env.OPENCLAW_PLUGIN_PATH ?? process.cwd();

  // Generate config file using plugins.load.paths to explicitly load the plugin
  const config = {
    gateway: {
      mode: 'local',
      bind: 'loopback',
      port,
    },
    plugins: {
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
    },
    ...(toolsDeny && toolsDeny.length > 0
      ? { tools: { deny: toolsDeny } }
      : {}),
  };

  const configPath = join(profileDir, 'openclaw.json');
  await writeFile(configPath, JSON.stringify(config, null, 2), 'utf8');

  // Also create minimal workspace structure
  const workspaceDir = join(profileDir, 'workspace');
  await mkdir(workspaceDir, { recursive: true });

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
    getLogs: () => logs.join(''),
    stop: async () => {
      await stopProcess(processRef);
      trackedProcesses.delete(processRef);
      await rm(profileDir, { recursive: true, force: true });
    },
  };
}
