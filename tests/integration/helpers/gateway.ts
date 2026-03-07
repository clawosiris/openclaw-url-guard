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
 * - Isolation: Each test suite gets its own gateway instance
 * - Cleanup: Resources are cleaned up even on test failure
 * - Port management: Uses dynamic ports to avoid conflicts
 * - Process tracking: Tracks spawned processes for emergency cleanup
 */

import { access } from 'node:fs/promises';
import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:net';
import type { ChildProcess } from 'node:child_process';
import type { UrlGuardConfig } from '../../../src/types';
import { generateGatewayConfigFile } from './config';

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
 *
 * Uses the "port 0" technique: bind to port 0, let the OS assign
 * an available port, then close the socket and use that port.
 *
 * @returns An available port number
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
 *
 * Uses exponential backoff to avoid hammering the endpoint
 * while the gateway is starting up.
 *
 * @param baseUrl - Gateway base URL
 * @param timeoutMs - Maximum time to wait
 * @throws If health check doesn't succeed within timeout
 */
async function waitForHealthy(baseUrl: string, timeoutMs: number): Promise<void> {
  const startedAt = Date.now();
  let attempt = 0;
  const healthPath = process.env.OPENCLAW_HEALTH_PATH ?? '/health';

  while (Date.now() - startedAt < timeoutMs) {
    try {
      const response = await fetch(`${baseUrl}${healthPath}`);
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
 *
 * Called before spawning to provide a clear error message
 * if the binary is missing.
 *
 * @returns true if openclaw is available
 */
export function hasOpenClawBinary(): boolean {
  const probe = spawnSync('openclaw', ['--help'], { stdio: 'ignore' });
  return probe.status === 0;
}

/**
 * Stop a gateway process gracefully.
 *
 * Sends SIGTERM first, waits 2 seconds, then SIGKILL if needed.
 *
 * @param processRef - The child process to stop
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
 *
 * Called on process exit, SIGINT, and SIGTERM to ensure
 * spawned gateways don't outlive the test runner.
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
 * Extends UrlGuardConfig with additional test options.
 */
export interface StartGatewayOptions extends UrlGuardConfig {
  /** Tools to deny at gateway level (for bypass protection testing) */
  toolsDeny?: string[];
}

/**
 * Start an OpenClaw gateway with the specified plugin configuration.
 *
 * This function:
 * 1. Finds an available port
 * 2. Generates a config file with the plugin configured
 * 3. Spawns the openclaw gateway subprocess
 * 4. Waits for the health endpoint to respond
 * 5. Returns an interface for interacting with the gateway
 *
 * @param options - Plugin configuration and test options
 * @returns Gateway instance with stop() method
 * @throws If openclaw binary is not available
 * @throws If gateway fails to start within timeout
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
  const host = process.env.OPENCLAW_HOST ?? '127.0.0.1';
  const baseUrl = `http://${host}:${port}`;

  // Generate config file
  const generatedConfig = await generateGatewayConfigFile({
    pluginConfig,
    port,
    host,
    toolsDeny,
  });

  await access(generatedConfig.filePath);

  // Spawn gateway process
  const args = [
    'gateway',
    '--config',
    generatedConfig.filePath,
    '--host',
    host,
    '--port',
    String(port),
  ];
  const processRef = spawn('openclaw', args, {
    stdio: ['ignore', 'pipe', 'pipe'],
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
    await generatedConfig.cleanup();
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
      await generatedConfig.cleanup();
    },
  };
}
