import { access } from 'node:fs/promises';
import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:net';
import type { ChildProcess } from 'node:child_process';
import type { UrlGuardConfig } from '../../../src/types';
import { generateGatewayConfigFile } from './config';

const GATEWAY_START_TIMEOUT_MS = 30_000;
const trackedProcesses = new Set<ChildProcess>();

export interface GatewayInstance {
  baseUrl: string;
  port: number;
  getLogs: () => string;
  stop: () => Promise<void>;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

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

    const backoff = Math.min(100 * 2 ** attempt, 2_000);
    attempt += 1;
    await sleep(backoff);
  }

  throw new Error(`Gateway health check timed out after ${timeoutMs}ms`);
}

export function hasOpenClawBinary(): boolean {
  const probe = spawnSync('openclaw', ['--help'], { stdio: 'ignore' });
  return probe.status === 0;
}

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

function cleanupTrackedProcesses(): void {
  for (const processRef of trackedProcesses) {
    if (processRef.exitCode === null && !processRef.killed) {
      processRef.kill('SIGKILL');
    }
  }
}

process.once('exit', cleanupTrackedProcesses);
process.once('SIGINT', cleanupTrackedProcesses);
process.once('SIGTERM', cleanupTrackedProcesses);

export interface StartGatewayOptions extends UrlGuardConfig {
  /** Tools to deny at gateway level (for bypass protection testing) */
  toolsDeny?: string[];
}

export async function startGateway(options: StartGatewayOptions): Promise<GatewayInstance> {
  if (!hasOpenClawBinary()) {
    throw new Error(
      'OpenClaw binary not found in PATH. Install openclaw or skip integration tests.'
    );
  }

  const { toolsDeny, ...pluginConfig } = options;

  const port = await findFreePort();
  const host = process.env.OPENCLAW_HOST ?? '127.0.0.1';
  const baseUrl = `http://${host}:${port}`;

  const generatedConfig = await generateGatewayConfigFile({
    pluginConfig,
    port,
    host,
    toolsDeny,
  });

  await access(generatedConfig.filePath);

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

  const logs: string[] = [];
  processRef.stdout?.on('data', (chunk: Buffer) => {
    logs.push(chunk.toString('utf8'));
  });
  processRef.stderr?.on('data', (chunk: Buffer) => {
    logs.push(chunk.toString('utf8'));
  });

  const onEarlyExit = new Promise<never>((_, reject) => {
    processRef.once('exit', (code, signal) => {
      reject(
        new Error(
          `Gateway exited before healthy (code=${String(code)}, signal=${String(signal)}):\n${logs.join('')}`
        )
      );
    });
  });

  try {
    await Promise.race([waitForHealthy(baseUrl, GATEWAY_START_TIMEOUT_MS), onEarlyExit]);
  } catch (error) {
    await stopProcess(processRef);
    trackedProcesses.delete(processRef);
    await generatedConfig.cleanup();
    throw error;
  }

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
