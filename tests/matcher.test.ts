/**
 * @file matcher.test.ts
 * @description Unit tests for URL hostname extraction and pattern matching logic.
 *
 * These tests verify the core URL filtering functionality that determines whether
 * a given URL is allowed or blocked based on hostname patterns and policy mode.
 *
 * Key concepts tested:
 * - Exact hostname matching (e.g., "example.com")
 * - Wildcard subdomain matching (e.g., "*.example.com")
 * - URL parsing and hostname extraction
 * - Three policy modes: allowlist, blocklist, and hybrid
 */

import { describe, expect, it } from 'vitest';
import { extractHostname, isAllowed, matchesHostnamePattern } from '../src/filters/matcher';
import type { UrlGuardConfig } from '../src/types';

/**
 * Tests for the matchesHostnamePattern function.
 *
 * This function compares a hostname against a pattern that may include wildcards.
 * Wildcards only match subdomains, not the bare domain itself.
 */
describe('matchesHostnamePattern', () => {
  /**
   * Test: Exact hostname matching
   *
   * When no wildcard is present, the hostname must match exactly.
   * This is the most restrictive form of matching.
   */
  it('matches exact hostnames', () => {
    // Same hostname should match
    expect(matchesHostnamePattern('example.com', 'example.com')).toBe(true);
    // Different hostname should not match
    expect(matchesHostnamePattern('example.com', 'other.com')).toBe(false);
  });

  /**
   * Test: Wildcard subdomain matching
   *
   * The pattern "*.example.com" matches any subdomain of example.com,
   * including nested subdomains (e.g., bar.foo.example.com).
   *
   * IMPORTANT: The wildcard does NOT match the bare domain itself.
   * This is intentional - if you want both, add both patterns.
   */
  it('matches wildcard subdomains only', () => {
    // Single-level subdomain matches wildcard
    expect(matchesHostnamePattern('foo.example.com', '*.example.com')).toBe(true);
    // Nested subdomain also matches wildcard
    expect(matchesHostnamePattern('bar.foo.example.com', '*.example.com')).toBe(true);
    // Bare domain does NOT match wildcard pattern
    expect(matchesHostnamePattern('example.com', '*.example.com')).toBe(false);
  });
});

/**
 * Tests for the extractHostname function.
 *
 * This function parses a URL and extracts just the hostname portion,
 * stripping ports, paths, query strings, and fragments.
 */
describe('extractHostname', () => {
  /**
   * Test: Full URL parsing
   *
   * Verify that hostname extraction works correctly regardless of:
   * - Protocol (https)
   * - Port number (:443)
   * - Path (/3/library/)
   * - Query string (?a=1)
   */
  it('extracts hostname from URLs with ports, paths, and query strings', () => {
    expect(extractHostname('https://docs.python.org:443/3/library/?a=1')).toBe('docs.python.org');
  });

  /**
   * Test: Invalid URL handling
   *
   * When given a malformed URL, the function should return null
   * rather than throwing an error. This allows safe filtering.
   */
  it('returns null for invalid URLs', () => {
    expect(extractHostname('not a url')).toBeNull();
  });
});

/**
 * Tests for the isAllowed function.
 *
 * This is the main policy enforcement function that combines hostname extraction,
 * pattern matching, and policy mode to determine if a URL should be allowed.
 */
describe('isAllowed', () => {
  /**
   * Test: Allowlist mode
   *
   * In allowlist mode, only URLs matching patterns in the allowlist are permitted.
   * Everything else is blocked by default.
   *
   * Use case: High-security environments where agents should only access
   * trusted documentation and reference sites.
   */
  it('supports allowlist mode', () => {
    const config: UrlGuardConfig = {
      mode: 'allowlist',
      allowlist: ['*.example.com', 'docs.python.org'],
    };

    // Subdomain matching allowlist wildcard - ALLOWED
    expect(isAllowed('https://api.example.com/path', config)).toBe(true);
    // Exact hostname in allowlist - ALLOWED
    expect(isAllowed('https://docs.python.org/3/', config)).toBe(true);
    // Not in allowlist - BLOCKED
    expect(isAllowed('https://evil.com', config)).toBe(false);
  });

  /**
   * Test: Blocklist mode
   *
   * In blocklist mode, all URLs are allowed EXCEPT those matching blocklist patterns.
   * This is more permissive than allowlist mode.
   *
   * Use case: General browsing with specific known-bad sites blocked.
   */
  it('supports blocklist mode', () => {
    const config: UrlGuardConfig = {
      mode: 'blocklist',
      blocklist: ['bad.example.com', '*.malware.test'],
    };

    // Not in blocklist - ALLOWED
    expect(isAllowed('https://good.example.com', config)).toBe(true);
    // Exact match in blocklist - BLOCKED
    expect(isAllowed('https://bad.example.com', config)).toBe(false);
    // Wildcard match in blocklist - BLOCKED
    expect(isAllowed('https://a.malware.test', config)).toBe(false);
  });

  /**
   * Test: Hybrid mode
   *
   * In hybrid mode, a URL must BOTH:
   * 1. Match a pattern in the allowlist, AND
   * 2. NOT match any pattern in the blocklist
   *
   * The blocklist acts as an override - even allowlisted domains can be blocked.
   *
   * Use case: Allow a broad category (e.g., *.example.com) but block
   * specific problematic subdomains within that category.
   */
  it('supports hybrid mode', () => {
    const config: UrlGuardConfig = {
      mode: 'hybrid',
      allowlist: ['*.example.com'],
      blocklist: ['blocked.example.com'],
    };

    // In allowlist, not in blocklist - ALLOWED
    expect(isAllowed('https://ok.example.com', config)).toBe(true);
    // In allowlist BUT also in blocklist - BLOCKED (blocklist wins)
    expect(isAllowed('https://blocked.example.com', config)).toBe(false);
    // Not in allowlist - BLOCKED
    expect(isAllowed('https://outside.com', config)).toBe(false);
  });
});
