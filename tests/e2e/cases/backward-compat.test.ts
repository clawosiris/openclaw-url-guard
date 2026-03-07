import { describe, expect, it } from 'vitest';
import { invokeToolWithHook, createMockApi, getPlugin } from '../harness';

describe('e2e: backward compatibility', () => {
  it('uses legacy policy behavior when scoring is disabled', async () => {
    // When scoring is disabled, only allowlist/blocklist should apply
    const result = await invokeToolWithHook(
      'web_fetch',
      { url: 'https://allowed-site.com/page' },
      {
        mode: 'allowlist',
        allowlist: ['allowed-site.com'],
        scoring: { enabled: false },
      }
    );

    expect(result.blocked).toBe(false);
  });

  it('registers hook correctly with plugin API', () => {
    const api = createMockApi({
      mode: 'allowlist',
      allowlist: ['example.com'],
    });

    const plugin = getPlugin();
    plugin.register(api as unknown as Parameters<typeof plugin.register>[0]);

    // The hook should be registered
    expect(typeof api.invokeHook).toBe('function');
  });

  it('plugin exports correct metadata', () => {
    const plugin = getPlugin();
    expect(plugin.id).toBe('openclaw-url-guard');
    expect(plugin.name).toBe('URL Guard');
    expect(typeof plugin.version).toBe('string');
    expect(typeof plugin.register).toBe('function');
  });
});
