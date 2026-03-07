/**
 * @file security.test.ts
 * @description Security-focused unit tests for the URL Guard plugin.
 *
 * These tests verify critical security hardening features including:
 * 1. Protocol scheme validation (block non-HTTP protocols)
 * 2. Private/internal IP blocking (SSRF prevention)
 * 3. URLhaus timeout handling (prevent DoS via slow responses)
 * 4. Error verbosity control (prevent information disclosure)
 *
 * Security context: These tests address vulnerabilities identified in
 * security audits (Issues #5, #14, #15) including SSRF risks and
 * information leakage.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { extractHostname, getBlockReason, isAllowed } from '../src/filters/matcher';
import { lookupUrlhaus } from '../src/filters/urlhaus';
import { safeWebFetchTool } from '../src/tools/safeFetch';
import type { ToolContext, UrlGuardConfig } from '../src/types';

/**
 * Helper to create a ToolContext for testing.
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

describe('security hardening', () => {
  /**
   * Protocol Scheme Validation Tests
   *
   * These tests verify that only HTTP and HTTPS protocols are allowed.
   * Non-HTTP protocols can be used for attacks:
   *
   * - javascript: Execute arbitrary JavaScript
   * - data: Embed malicious content
   * - file: Read local files (information disclosure)
   * - ftp: Access FTP servers (potentially internal)
   *
   * The plugin blocks these by returning null from extractHostname(),
   * which causes the URL to fail validation.
   */
  describe('protocol scheme validation', () => {
    /**
     * Test: Block dangerous protocols
     *
     * Each of these protocols represents a different attack vector:
     * - javascript:alert(1) - XSS injection
     * - data:text/plain,hi - Content injection
     * - file:///etc/passwd - Local file read
     * - ftp://example.com - Non-HTTP network access
     *
     * All should return null, causing the URL to be rejected.
     */
    it('blocks non-http protocols', () => {
      expect(extractHostname('javascript:alert(1)')).toBeNull();
      expect(extractHostname('data:text/plain,hi')).toBeNull();
      expect(extractHostname('file:///etc/passwd')).toBeNull();
      expect(extractHostname('ftp://example.com/file.txt')).toBeNull();
    });
  });

  /**
   * Private/Internal IP Blocking Tests (SSRF Prevention)
   *
   * Server-Side Request Forgery (SSRF) attacks trick the server into
   * making requests to internal resources. The plugin blocks common
   * SSRF targets including:
   *
   * - 127.0.0.0/8: Localhost
   * - 10.0.0.0/8: Class A private network
   * - 172.16.0.0/12: Class B private network
   * - 192.168.0.0/16: Class C private network
   * - 169.254.0.0/16: Link-local / cloud metadata
   * - ::1: IPv6 localhost
   */
  describe('private/internal IP blocking', () => {
    const config: UrlGuardConfig = {
      mode: 'blocklist',
      blocklist: [],
      blockPrivateIps: true, // Enable SSRF protection
    };

    /**
     * Test: Block localhost and private IP ranges
     *
     * These are the most common SSRF targets. An attacker might try
     * to access internal admin panels, databases, or other services.
     */
    it('blocks localhost and private ranges', () => {
      // Localhost (127.0.0.0/8)
      expect(isAllowed('http://127.0.0.1', config)).toBe(false);
      // Class A private (10.0.0.0/8)
      expect(isAllowed('http://10.1.2.3', config)).toBe(false);
      // Class C private (192.168.0.0/16)
      expect(isAllowed('http://192.168.1.20', config)).toBe(false);
      // Link-local (169.254.0.0/16)
      expect(isAllowed('http://169.254.10.10', config)).toBe(false);
      // IPv6 localhost
      expect(isAllowed('http://[::1]', config)).toBe(false);
    });

    /**
     * Test: Block cloud metadata endpoint
     *
     * 169.254.169.254 is the AWS/GCP/Azure instance metadata service.
     * SSRF to this endpoint can leak:
     * - IAM credentials
     * - Instance identity
     * - User data scripts (may contain secrets)
     *
     * This is one of the most critical SSRF targets in cloud environments.
     */
    it('blocks cloud metadata endpoint', () => {
      const url = 'http://169.254.169.254/latest/meta-data';
      expect(isAllowed(url, config)).toBe(false);
      // Verify the reason is informative
      expect(getBlockReason(url, config)).toBe('private or internal hostname/IP blocked');
    });
  });

  /**
   * URLhaus Timeout Handling Tests
   *
   * The URLhaus API might be slow or unresponsive. Without proper timeout
   * handling, a malicious actor could cause a denial-of-service by making
   * the plugin wait indefinitely.
   *
   * The plugin uses AbortController to enforce a 5-second timeout.
   */
  describe('URLhaus timeout handling', () => {
    const originalFetch = globalThis.fetch;

    /**
     * Setup: Use fake timers and create a fetch mock that never resolves.
     * This simulates a slow or hanging API response.
     */
    beforeEach(() => {
      vi.useFakeTimers();
      globalThis.fetch = vi.fn((_, init?: RequestInit) => {
        const signal = init?.signal as AbortSignal | undefined;

        // Return a promise that never resolves on its own
        return new Promise<Response>((_, reject) => {
          // But DO reject when aborted
          signal?.addEventListener('abort', () => {
            reject(new DOMException('Aborted', 'AbortError'));
          });
        });
      }) as unknown as typeof fetch;
    });

    afterEach(() => {
      vi.useRealTimers();
      vi.restoreAllMocks();
      globalThis.fetch = originalFetch;
    });

    /**
     * Test: Timeout after 5 seconds
     *
     * The URLhaus lookup should abort after 5 seconds and return an
     * "unavailable" result. This allows the fail-open/fail-closed
     * logic to handle the situation appropriately.
     */
    it('returns unavailable timeout response', async () => {
      const lookupPromise = lookupUrlhaus('https://example.com');

      // Fast-forward 5 seconds (the timeout value)
      await vi.advanceTimersByTimeAsync(5000);

      await expect(lookupPromise).resolves.toEqual({
        listed: false,
        unavailable: true,
        reason: 'urlhaus lookup timed out',
      });
    });
  });

  /**
   * Error Verbosity Control Tests
   *
   * Detailed error messages can leak sensitive information:
   * - Score thresholds reveal security policy
   * - Threat feed names reveal detection capabilities
   * - Scoring logic helps attackers evade detection
   *
   * The plugin provides two modes:
   * - verboseErrors: false (default) - Minimal "URL blocked by policy"
   * - verboseErrors: true - Full details for debugging
   */
  describe('error verbosity control', () => {
    /**
     * Test: Minimal response by default
     *
     * When verboseErrors is not enabled (or false), blocked responses
     * should only include the essential information:
     * - error: Generic message
     * - hostname: What was blocked
     *
     * No score, threshold, or feed information should leak.
     */
    it('returns minimal block response by default', async () => {
      const { ctx, invokeMock } = createContext({
        mode: 'allowlist',
        allowlist: ['docs.python.org'],
        // Note: logging.verboseErrors not set (defaults to false)
      });

      const result = await safeWebFetchTool.handler({ url: 'https://evil.example' }, ctx);

      // Only essential info, no internal details
      expect(result).toEqual({
        error: 'URL blocked by policy',
        hostname: 'evil.example',
      });
      expect(invokeMock).not.toHaveBeenCalled();
    });

    /**
     * Test: Detailed response when verbose enabled
     *
     * When verboseErrors is true, include additional debugging info.
     * This is useful for operators troubleshooting policy issues.
     *
     * The response includes:
     * - reason: Why it was blocked (e.g., "not in allowlist")
     */
    it('returns detailed block response when verboseErrors=true', async () => {
      const { ctx, invokeMock } = createContext({
        mode: 'allowlist',
        allowlist: ['docs.python.org'],
        logging: {
          verboseErrors: true, // Enable detailed responses
        },
      });

      const result = await safeWebFetchTool.handler({ url: 'https://evil.example' }, ctx);

      // Includes reason for debugging
      expect(result).toEqual({
        error: 'URL blocked by policy',
        hostname: 'evil.example',
        reason: 'not in allowlist',
      });
      expect(invokeMock).not.toHaveBeenCalled();
    });
  });
});
