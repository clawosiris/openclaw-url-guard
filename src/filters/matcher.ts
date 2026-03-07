import { normalizeConfig } from '../config';
import type { UrlGuardConfig } from '../types';

const ALLOWED_PROTOCOLS = ['http:', 'https:'];
const PRIVATE_IP_PATTERNS = [
  /^127\./,
  /^10\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^192\.168\./,
  /^169\.254\./,
  /^0\./,
  /^\[?::1\]?$/i,
  /^\[?fc[0-9a-f]{2}:/i,
  /^\[?fe80:/i,
  /^\[?::ffff:127\./i,
  /^\[?::ffff:10\./i,
  /^\[?::ffff:172\.(1[6-9]|2\d|3[01])\./i,
  /^\[?::ffff:192\.168\./i,
];
const PRIVATE_HOSTNAME_PATTERNS = [
  /^localhost$/i,
  /\.localhost$/i,
  /^localhost\.localdomain$/i,
  /\.local$/i,
];

function normalizeHostname(value: string): string {
  return value.trim().toLowerCase().replace(/\.$/, '');
}

export function extractHostname(url: string): string | null {
  try {
    const parsed = new URL(url);
    if (!ALLOWED_PROTOCOLS.includes(parsed.protocol)) {
      return null;
    }

    return normalizeHostname(parsed.hostname);
  } catch {
    return null;
  }
}

export function isPrivateIp(hostname: string): boolean {
  return (
    PRIVATE_IP_PATTERNS.some((pattern) => pattern.test(normalizeHostname(hostname))) ||
    isPrivateHostname(hostname)
  );
}

export function isPrivateHostname(hostname: string): boolean {
  return PRIVATE_HOSTNAME_PATTERNS.some((pattern) => pattern.test(normalizeHostname(hostname)));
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
  if (normalizedConfig.blockPrivateIps && (isPrivateIp(hostname) || isPrivateHostname(hostname))) {
    return false;
  }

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
  if (normalizedConfig.blockPrivateIps && (isPrivateIp(hostname) || isPrivateHostname(hostname))) {
    return 'private or internal hostname/IP blocked';
  }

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
