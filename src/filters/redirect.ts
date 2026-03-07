import type { UrlGuardConfig } from '../types';
import { validateDnsResolution } from './dns';
import { extractHostname, isAllowed, isPrivateHostname } from './matcher';

export interface RedirectResult {
  allowed: boolean;
  finalUrl?: string;
  response?: Response;
  blockReason?: string;
  redirectChain?: string[];
}

export async function fetchWithRedirectValidation(
  url: string,
  config: UrlGuardConfig,
  options: RequestInit = {},
  maxRedirects: number = 10
): Promise<RedirectResult> {
  const redirectChain: string[] = [url];
  let currentUrl = url;
  let redirectCount = 0;

  while (redirectCount < maxRedirects) {
    const hostname = extractHostname(currentUrl);
    if (!hostname) {
      return { allowed: false, blockReason: 'invalid URL', redirectChain };
    }

    if (config.blockPrivateIps && isPrivateHostname(hostname)) {
      return { allowed: false, blockReason: 'private hostname blocked', redirectChain };
    }

    if (!isAllowed(currentUrl, config)) {
      return { allowed: false, blockReason: 'URL blocked by policy', redirectChain };
    }

    if (config.ssrf?.validateDns !== false) {
      const dnsResult = await validateDnsResolution(hostname, config.ssrf?.dnsTimeoutMs);
      if (!dnsResult.allowed) {
        return {
          allowed: false,
          blockReason:
            dnsResult.error ||
            `DNS resolved to private IP: ${dnsResult.blockedAddress ?? 'unknown'}`,
          redirectChain,
        };
      }
    }

    const response = await fetch(currentUrl, { ...options, redirect: 'manual' });
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('Location');
      if (!location) {
        return { allowed: false, blockReason: 'redirect without Location header', redirectChain };
      }

      const nextUrl = new URL(location, currentUrl).href;
      if (currentUrl.startsWith('https://') && nextUrl.startsWith('http://')) {
        if (config.ssrf?.allowProtocolDowngrade !== true) {
          return { allowed: false, blockReason: 'protocol downgrade blocked', redirectChain };
        }
      }

      redirectChain.push(nextUrl);
      currentUrl = nextUrl;
      redirectCount += 1;
      continue;
    }

    return { allowed: true, finalUrl: currentUrl, response, redirectChain };
  }

  return { allowed: false, blockReason: 'too many redirects', redirectChain };
}
