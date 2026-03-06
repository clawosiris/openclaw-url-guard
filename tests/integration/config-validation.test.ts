import { describe, expect, it } from 'vitest';
import { startGateway } from './helpers/gateway';
import { canRunRealGateway, maybeDescribe, skipReason } from './helpers/test-mode';

if (!canRunRealGateway) {
  describe('integration: config validation', () => {
    it.skip(`skipped: ${skipReason()}`, () => {});
  });
}

async function expectGatewayStartFailure(config: unknown): Promise<string> {
  try {
    await startGateway(config as never);
    throw new Error('Expected gateway startup to fail, but it succeeded');
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
}

maybeDescribe('integration: config validation', () => {
  it('fails with missing mode field', async () => {
    const message = await expectGatewayStartFailure({
      allowlist: ['example.com'],
    });

    expect(message.toLowerCase()).toContain('mode');
  });

  it('fails with invalid mode value', async () => {
    const message = await expectGatewayStartFailure({
      mode: 'invalid_mode',
      allowlist: ['example.com'],
    });

    expect(message.toLowerCase()).toContain('mode');
  });

  it('defines behavior for allowlist mode without allowlist', async () => {
    let gateway;
    try {
      gateway = await startGateway({
        mode: 'allowlist',
      });

      expect(gateway).toBeDefined();
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      expect(message.toLowerCase()).toContain('allowlist');
    } finally {
      if (gateway) {
        await gateway.stop();
      }
    }
  });
});
