/**
 * @file ssrf-bypass.test.ts
 * @description Tests for SSRF (Server-Side Request Forgery) bypass prevention.
 *
 * This test suite addresses sophisticated SSRF attack vectors that bypass
 * simple hostname-based validation. These were identified in security
 * review #15 and fixed in PR #16.
 *
 * SSRF bypass techniques tested:
 * 1. Hostname tricks (localhost variants, .local domains)
 * 2. DNS rebinding (hostname resolves to private IP)
 * 3. Redirect chains (initial URL is public, redirect target is private)
 *
 * Each technique is a real-world attack vector used against web applications.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { validateDnsResolution } from '../src/filters/dns';
import { fetchWithRedirectValidation } from '../src/filters/redirect';
import { isAllowed } from '../src/filters/matcher';
import { safeWebFetchTool } from '../src/tools/safeFetch';
import type { ToolContext, UrlGuardConfig } from '../src/types';

// Mock the DNS lookup module to control resolution results
vi.mock('dns/promises', () => ({
  lookup: vi.fn(),
}));

import { lookup } from 'dns/promises';

const lookupMock = vi.mocked(lookup);

/**
 * Helper to create a ToolContext for SSRF tests.
 */
function createContext(config: UrlGuardConfig): {
  ctx: ToolContext;
  invokeMock: ReturnType<typeof vi.fn>;
} {
  const invokeMock = vi.fn().mockResolvedValue({ ok: true });
  return {
    ctx: {
      config,
      runtime: {
        tools: {
          invoke: invokeMock,
        },
      },
      logger: {
        warn: vi.fn(),
      },
    },
    invokeMock,
  };
}

/**
 * Hostname-Based SSRF Blocking Tests
 *
 * These tests verify that known-dangerous hostnames are blocked regardless
 * of the configured allowlist/blocklist. This is defense-in-depth against
 * configuration mistakes.
 */
describe('hostname-based SSRF blocking', () => {
  const config: UrlGuardConfig = {
    mode: 'blocklist',
    blocklist: [], // Empty - relying on blockPrivateIps
    blockPrivateIps: true,
  };

  /**
   * Test: Block localhost variants and .local domains
   *
   * "localhost" and its variants resolve to 127.0.0.1 but bypass simple
   * IP-based checks. The plugin blocks these at the hostname level.
   *
   * Attack scenario: An attacker uses "http://localhost/admin" to access
   * the local admin panel, bypassing IP-based SSRF protection.
   *
   * Variants blocked:
   * - localhost (standard)
   * - LOCALHOST (case variation)
   * - api.localhost (subdomain)
   * - localhost.localdomain (FQDN form)
   * - *.local (mDNS/Bonjour domains, often internal)
   */
  it('blocks localhost variants and .local domains', () => {
    // Standard localhost
    expect(isAllowed('http://localhost/path', config)).toBe(false);
    // Case variation - hostname matching should be case-insensitive
    expect(isAllowed('http://LOCALHOST/path', config)).toBe(false);
    // Subdomain of localhost
    expect(isAllowed('http://api.localhost/path', config)).toBe(false);
    // Fully-qualified localhost
    expect(isAllowed('http://localhost.localdomain/path', config)).toBe(false);
    // .local domains (mDNS/Bonjour - typically internal devices)
    expect(isAllowed('http://printer.local/path', config)).toBe(false);
  });
});

/**
 * DNS Resolution Validation Tests
 *
 * These tests verify the DNS rebinding protection. DNS rebinding is an attack
 * where a hostname initially resolves to a public IP (passing validation) but
 * later resolves to a private IP (hitting internal services).
 *
 * The plugin resolves hostnames BEFORE making requests and blocks if ANY
 * resolved IP is private.
 */
describe('DNS resolution validation', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.clearAllMocks();
  });

  /**
   * Test: Block hostname resolving to localhost
   *
   * Attack scenario:
   * 1. Attacker controls "evil.attacker.com"
   * 2. DNS for evil.attacker.com returns 127.0.0.1
   * 3. Without DNS validation, the request would reach localhost
   *
   * The plugin resolves the hostname first and blocks private IPs.
   */
  it('blocks hostname resolving to 127.0.0.1', async () => {
    // Mock DNS to return localhost
    lookupMock.mockResolvedValueOnce([{ address: '127.0.0.1', family: 4 }]);

    const result = await validateDnsResolution('evil.attacker.com');

    expect(result.allowed).toBe(false);
    expect(result.blockedAddress).toBe('127.0.0.1');
  });

  /**
   * Test: Block hostname resolving to cloud metadata endpoint
   *
   * Attack scenario:
   * 1. Attacker controls "metadata.attacker.com"
   * 2. DNS returns 169.254.169.254 (AWS/GCP/Azure metadata service)
   * 3. Request would leak IAM credentials and instance metadata
   *
   * This is one of the most impactful SSRF attacks in cloud environments.
   */
  it('blocks hostname resolving to 169.254.169.254', async () => {
    lookupMock.mockResolvedValueOnce([{ address: '169.254.169.254', family: 4 }]);

    const result = await validateDnsResolution('metadata.attacker.com');

    expect(result.allowed).toBe(false);
    expect(result.blockedAddress).toBe('169.254.169.254');
  });

  /**
   * Test: Fail closed on DNS timeout
   *
   * If DNS resolution times out, the plugin should block the request
   * rather than allowing it. This prevents an attacker from using DNS
   * delays to bypass validation.
   *
   * The timeout is configurable (default: 5 seconds).
   */
  it('fails closed on DNS timeout', async () => {
    vi.useFakeTimers();
    // Mock DNS to never resolve (simulating timeout)
    lookupMock.mockImplementationOnce(
      () => new Promise(() => {}) as Promise<{ address: string; family: number }[]>
    );

    const resultPromise = validateDnsResolution('timeout.test', 1); // 1ms timeout for test
    await vi.advanceTimersByTimeAsync(1);

    await expect(resultPromise).resolves.toMatchObject({
      allowed: false,
      error: 'DNS resolution timed out',
    });
  });
});

/**
 * Redirect Chain Validation Tests
 *
 * These tests verify protection against redirect-based SSRF. An attacker
 * can use a public URL that redirects to a private target.
 *
 * Attack flow:
 * 1. Request to https://public.attacker.com (passes validation)
 * 2. Server returns 302 redirect to http://127.0.0.1/admin
 * 3. Without protection, the client follows the redirect to localhost
 *
 * The plugin validates EACH hop in the redirect chain.
 */
describe('redirect chain validation', () => {
  const originalFetch = globalThis.fetch;
  const config: UrlGuardConfig = {
    mode: 'blocklist',
    blocklist: [],
    blockPrivateIps: true,
    ssrf: {
      validateDns: false, // Disable for isolated redirect testing
    },
  };

  beforeEach(() => {
    globalThis.fetch = vi.fn() as unknown as typeof fetch;
  });

  afterEach(() => {
    vi.restoreAllMocks();
    globalThis.fetch = originalFetch;
  });

  /**
   * Test: Block redirect to localhost
   *
   * The redirect chain validator intercepts the redirect BEFORE following
   * it and validates the target URL against the same policy.
   */
  it('blocks redirect to localhost', async () => {
    // Mock initial request returning a redirect to localhost
    vi.mocked(globalThis.fetch).mockResolvedValueOnce(
      new Response(null, { status: 302, headers: { Location: 'http://localhost/admin' } })
    );

    const result = await fetchWithRedirectValidation('http://example.com', config);

    expect(result.allowed).toBe(false);
    expect(result.blockReason).toContain('private');
  });

  /**
   * Test: Block protocol downgrade
   *
   * HTTPS to HTTP redirects are blocked by default because:
   * 1. It's often unintentional (misconfiguration)
   * 2. It can leak credentials/tokens
   * 3. It's a common SSRF evasion technique
   *
   * The allowProtocolDowngrade option can override this if needed.
   */
  it('blocks protocol downgrade by default', async () => {
    // Mock redirect from HTTPS to HTTP
    vi.mocked(globalThis.fetch).mockResolvedValueOnce(
      new Response(null, { status: 302, headers: { Location: 'http://example.com/landing' } })
    );

    const result = await fetchWithRedirectValidation('https://example.com', config);

    expect(result.allowed).toBe(false);
    expect(result.blockReason).toContain('downgrade');
  });

  /**
   * Test: Block after max redirects
   *
   * Infinite redirect loops can cause DoS. The plugin limits the number
   * of redirects followed (default: 10, configurable).
   */
  it('blocks after max redirects', async () => {
    // Mock every request to return another redirect
    vi.mocked(globalThis.fetch).mockResolvedValue(
      new Response(null, { status: 302, headers: { Location: '/next' } })
    );

    const result = await fetchWithRedirectValidation('http://loop.test/start', config, {}, 2);

    expect(result.allowed).toBe(false);
    expect(result.blockReason).toContain('too many');
  });
});

/**
 * Integration test: SSRF protection in safe_web_fetch
 *
 * Verify that the DNS validation is properly integrated into the
 * safe_web_fetch tool handler.
 */
describe('safe fetch SSRF integration', () => {
  afterEach(() => {
    vi.clearAllMocks();
  });

  /**
   * Test: DNS resolution check blocks private IP targets
   *
   * End-to-end test showing that a hostname resolving to a private IP
   * is blocked at the tool handler level, not just the DNS module.
   */
  it('blocks when DNS resolves to private address', async () => {
    // Mock DNS to return localhost for any lookup
    lookupMock.mockResolvedValueOnce([{ address: '127.0.0.1', family: 4 }]);

    const { ctx, invokeMock } = createContext({
      mode: 'blocklist',
      blocklist: [],
      ssrf: {
        validateDns: true, // Enable DNS validation
        validateRedirects: false,
      },
      logging: {
        verboseErrors: true,
      },
    });

    const result = await safeWebFetchTool.handler({ url: 'http://public.example/path' }, ctx);

    // Request should be blocked with informative error
    expect(result).toEqual({
      error: 'URL blocked by policy',
      hostname: 'public.example',
      reason: 'DNS resolved to private IP: 127.0.0.1',
    });
    // Native web_fetch should NOT be called
    expect(invokeMock).not.toHaveBeenCalled();
  });
});
