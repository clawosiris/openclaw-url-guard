import { normalizeConfig } from '../config';
import type { UrlGuardConfig } from '../types';

function normalizeHostname(value: string): string {
  return value.trim().toLowerCase().replace(/\.$/, '');
}

export function extractHostname(url: string): string | null {
  try {
    const parsed = new URL(url);
    return normalizeHostname(parsed.hostname);
  } catch {
    return null;
  }
}

export function matchesHostnamePattern(hostname: string, pattern: string): boolean {
  const normalizedHost = normalizeHostname(hostname);
  const normalizedPattern = normalizeHostname(pattern);

  if (normalizedPattern.startsWith('*.')) {
    const suffix = normalizedPattern.slice(2);
    if (!suffix || normalizedHost === suffix) {
      return false;
    }

    return normalizedHost.endsWith(`.${suffix}`);
  }

  return normalizedHost === normalizedPattern;
}

function matchesAnyPattern(hostname: string, patterns: string[]): boolean {
  return patterns.some((pattern) => matchesHostnamePattern(hostname, pattern));
}

export function isAllowed(url: string, config: UrlGuardConfig): boolean {
  const hostname = extractHostname(url);
  if (!hostname) {
    return false;
  }

  const normalizedConfig = normalizeConfig(config);
  const allowlist = normalizedConfig.allowlist ?? [];
  const blocklist = normalizedConfig.blocklist ?? [];

  switch (normalizedConfig.mode) {
    case 'allowlist': {
      return matchesAnyPattern(hostname, allowlist);
    }
    case 'blocklist': {
      return !matchesAnyPattern(hostname, blocklist);
    }
    case 'hybrid': {
      const inAllowlist = matchesAnyPattern(hostname, allowlist);
      const inBlocklist = matchesAnyPattern(hostname, blocklist);
      return inAllowlist && !inBlocklist;
    }
    default:
      return false;
  }
}

export function getBlockReason(url: string, config: UrlGuardConfig): string {
  const hostname = extractHostname(url);
  if (!hostname) {
    return 'invalid URL';
  }

  const normalizedConfig = normalizeConfig(config);
  const allowlist = normalizedConfig.allowlist ?? [];
  const blocklist = normalizedConfig.blocklist ?? [];

  if (normalizedConfig.mode === 'allowlist' && !matchesAnyPattern(hostname, allowlist)) {
    return 'not in allowlist';
  }

  if (normalizedConfig.mode === 'blocklist' && matchesAnyPattern(hostname, blocklist)) {
    return 'in blocklist';
  }

  if (normalizedConfig.mode === 'hybrid') {
    if (!matchesAnyPattern(hostname, allowlist)) {
      return 'not in allowlist';
    }

    if (matchesAnyPattern(hostname, blocklist)) {
      return 'in blocklist';
    }
  }

  return 'blocked by policy';
}
