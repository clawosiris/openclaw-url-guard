import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { GatewayInstance } from './helpers/gateway';
import { startGateway } from './helpers/gateway';
import { callSafeWebFetch } from './helpers/client';
import { canRunRealGateway, maybeDescribe, skipReason } from './helpers/test-mode';

if (!canRunRealGateway) {
  describe('integration: urlhaus fixture', () => {
    it.skip(`skipped: ${skipReason()}`, () => {});
  });
}

maybeDescribe('integration: urlhaus fixture', () => {
  let gateway: GatewayInstance;

  beforeAll(async () => {
    process.env.URLHAUS_FIXTURE_FILE =
      process.env.URLHAUS_FIXTURE_FILE ?? 'tests/integration/fixtures/urlhaus-sample.csv';

    gateway = await startGateway({
      mode: 'blocklist',
      blocklist: [],
      allowlist: [],
      threatFeeds: {
        urlhaus: true,
        mode: 'fail-open',
      },
      logging: {
        enabled: true,
        logBlocked: true,
        verboseErrors: true,
      },
    });
  });

  afterAll(async () => {
    await gateway.stop();
    delete process.env.URLHAUS_FIXTURE_FILE;
  });

  it('blocks URL listed in fixture feed', async () => {
    const result = await callSafeWebFetch(
      gateway.baseUrl,
      'http://malicious-download.example/payload'
    );

    expect(result.blocked).toBe(true);
    expect(result.reason?.toLowerCase()).toContain('urlhaus');
  });

  it('allows clean URL not present in fixture feed', async () => {
    const result = await callSafeWebFetch(gateway.baseUrl, 'https://clean-example.com/safe');

    expect(result.blocked).toBe(false);
  });
});
