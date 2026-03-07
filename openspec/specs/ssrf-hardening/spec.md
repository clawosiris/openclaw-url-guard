# SSRF Hardening Specification

## Overview

This spec defines comprehensive SSRF (Server-Side Request Forgery) protection for the URL Guard plugin, addressing bypass vectors identified in security review (issue #15).

## 1. Hostname-Based Private Target Blocking

### Requirements

When `blockPrivateIps: true` (default), the following hostnames MUST be blocked:

1. **Localhost variants**:
   - `localhost` (exact, case-insensitive)
   - `*.localhost` (any subdomain)
   - `localhost.localdomain`
   
2. **Local TLD**:
   - `*.local` (mDNS/Bonjour)
   
3. **Numeric localhost**:
   - Already covered by IP regex patterns

### Implementation

```typescript
// In src/filters/matcher.ts

const PRIVATE_HOSTNAMES = [
  /^localhost$/i,
  /\.localhost$/i,
  /^localhost\.localdomain$/i,
  /\.local$/i,
];

export function isPrivateHostname(hostname: string): boolean {
  const normalized = hostname.toLowerCase().replace(/\.$/, '');
  return PRIVATE_HOSTNAMES.some(pattern => pattern.test(normalized));
}
```

### Integration Point

Update `isAllowed()` to call `isPrivateHostname()` when `blockPrivateIps` is enabled.

## 2. DNS Resolution Validation

### Requirements

Before allowing a request, the plugin MUST:

1. Resolve the target hostname to IP addresses
2. Check ALL resolved addresses (A and AAAA records)
3. Block if ANY resolved IP is in a private/reserved range
4. Handle resolution failures with fail-closed behavior (block on error)
5. Respect a configurable timeout (default: 5000ms)

### Private/Reserved IP Ranges to Block

- `127.0.0.0/8` (loopback)
- `10.0.0.0/8` (private)
- `172.16.0.0/12` (private)
- `192.168.0.0/16` (private)
- `169.254.0.0/16` (link-local)
- `0.0.0.0/8` (current network)
- `::1/128` (IPv6 loopback)
- `fc00::/7` (IPv6 unique local)
- `fe80::/10` (IPv6 link-local)
- `::ffff:0:0/96` mapped to any above IPv4

### Implementation

```typescript
// New file: src/filters/dns.ts

import { promises as dns } from 'dns';
import { isPrivateIp } from './matcher';

export interface DnsValidationResult {
  allowed: boolean;
  addresses?: string[];
  blockedAddress?: string;
  error?: string;
}

export async function validateDnsResolution(
  hostname: string,
  timeoutMs: number = 5000
): Promise<DnsValidationResult> {
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);
    
    const addresses = await dns.lookup(hostname, { 
      all: true,
      signal: controller.signal 
    });
    clearTimeout(timeout);
    
    for (const addr of addresses) {
      if (isPrivateIp(addr.address)) {
        return {
          allowed: false,
          addresses: addresses.map(a => a.address),
          blockedAddress: addr.address,
        };
      }
    }
    
    return { allowed: true, addresses: addresses.map(a => a.address) };
  } catch (error) {
    // Fail closed on DNS errors
    return {
      allowed: false,
      error: error instanceof Error ? error.message : 'DNS resolution failed',
    };
  }
}
```

### Configuration

```yaml
plugins:
  url-guard:
    ssrf:
      validateDns: true        # default: true
      dnsTimeoutMs: 5000       # default: 5000
```

## 3. Redirect Chain Validation

### Requirements

1. Disable automatic redirect following in fetch
2. Manually handle redirects (3xx responses)
3. For each redirect:
   - Extract `Location` header
   - Validate new URL against full policy (hostname + DNS)
   - Block protocol downgrades (https → http) unless explicitly allowed
4. Enforce maximum redirect depth (default: 10)
5. Return final response or block reason

### Implementation

```typescript
// New file: src/filters/redirect.ts

import { validateDnsResolution } from './dns';
import { isAllowed, isPrivateHostname, extractHostname } from './matcher';
import type { UrlGuardConfig } from '../types';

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
    // Validate current URL
    const hostname = extractHostname(currentUrl);
    if (!hostname) {
      return { allowed: false, blockReason: 'invalid URL', redirectChain };
    }
    
    // Check hostname policy
    if (config.blockPrivateIps && isPrivateHostname(hostname)) {
      return { allowed: false, blockReason: 'private hostname blocked', redirectChain };
    }
    
    if (!isAllowed(currentUrl, config)) {
      return { allowed: false, blockReason: 'URL blocked by policy', redirectChain };
    }
    
    // DNS validation
    if (config.ssrf?.validateDns !== false) {
      const dnsResult = await validateDnsResolution(hostname, config.ssrf?.dnsTimeoutMs);
      if (!dnsResult.allowed) {
        return { 
          allowed: false, 
          blockReason: dnsResult.error || `DNS resolved to private IP: ${dnsResult.blockedAddress}`,
          redirectChain 
        };
      }
    }
    
    // Fetch with redirect: 'manual'
    const response = await fetch(currentUrl, { ...options, redirect: 'manual' });
    
    // Check for redirect
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('Location');
      if (!location) {
        return { allowed: false, blockReason: 'redirect without Location header', redirectChain };
      }
      
      // Resolve relative URLs
      const nextUrl = new URL(location, currentUrl).href;
      
      // Check protocol downgrade
      if (currentUrl.startsWith('https://') && nextUrl.startsWith('http://')) {
        if (config.ssrf?.allowProtocolDowngrade !== true) {
          return { allowed: false, blockReason: 'protocol downgrade blocked', redirectChain };
        }
      }
      
      redirectChain.push(nextUrl);
      currentUrl = nextUrl;
      redirectCount++;
      continue;
    }
    
    // Not a redirect - return response
    return { allowed: true, finalUrl: currentUrl, response, redirectChain };
  }
  
  return { allowed: false, blockReason: 'too many redirects', redirectChain };
}
```

### Configuration

```yaml
plugins:
  url-guard:
    ssrf:
      validateRedirects: true      # default: true
      maxRedirects: 10             # default: 10
      allowProtocolDowngrade: false # default: false
```

## 4. Log Sanitization

### Requirements

Sanitize URL strings before including in log messages to prevent log injection.

```typescript
function sanitizeForLog(input: string): string {
  return input
    .replace(/[\x00-\x1F\x7F]/g, '') // Remove control characters
    .slice(0, 2048);                  // Limit length
}
```

## 5. Config Schema Updates

Add to `openclaw.plugin.json` configSchema:

```json
{
  "ssrf": {
    "type": "object",
    "properties": {
      "validateDns": {
        "type": "boolean",
        "default": true,
        "description": "Resolve DNS and validate IPs before requests"
      },
      "dnsTimeoutMs": {
        "type": "number",
        "default": 5000,
        "description": "DNS resolution timeout in milliseconds"
      },
      "validateRedirects": {
        "type": "boolean",
        "default": true,
        "description": "Validate each redirect hop against policy"
      },
      "maxRedirects": {
        "type": "number",
        "default": 10,
        "description": "Maximum number of redirects to follow"
      },
      "allowProtocolDowngrade": {
        "type": "boolean",
        "default": false,
        "description": "Allow HTTPS to HTTP redirects"
      }
    }
  }
}
```

## 6. Test Cases

### Hostname Blocking Tests

```typescript
describe('hostname-based SSRF blocking', () => {
  it('blocks http://localhost', () => {
    expect(isAllowed('http://localhost/path', config)).toBe(false);
  });
  
  it('blocks http://LOCALHOST (case insensitive)', () => {
    expect(isAllowed('http://LOCALHOST/path', config)).toBe(false);
  });
  
  it('blocks http://sub.localhost', () => {
    expect(isAllowed('http://api.localhost/path', config)).toBe(false);
  });
  
  it('blocks http://host.local', () => {
    expect(isAllowed('http://printer.local/path', config)).toBe(false);
  });
});
```

### DNS Validation Tests

```typescript
describe('DNS resolution validation', () => {
  it('blocks hostname resolving to 127.0.0.1', async () => {
    // Mock dns.lookup to return 127.0.0.1
    const result = await validateDnsResolution('evil.attacker.com');
    expect(result.allowed).toBe(false);
  });
  
  it('blocks hostname resolving to 169.254.169.254', async () => {
    // AWS metadata endpoint
    const result = await validateDnsResolution('metadata.attacker.com');
    expect(result.allowed).toBe(false);
  });
  
  it('fails closed on DNS timeout', async () => {
    const result = await validateDnsResolution('timeout.test', 1);
    expect(result.allowed).toBe(false);
  });
});
```

### Redirect Chain Tests

```typescript
describe('redirect chain validation', () => {
  it('blocks redirect to localhost', async () => {
    // Mock: example.com redirects to http://localhost
    const result = await fetchWithRedirectValidation('http://example.com', config);
    expect(result.allowed).toBe(false);
    expect(result.blockReason).toContain('private');
  });
  
  it('blocks protocol downgrade by default', async () => {
    // Mock: https://example.com redirects to http://example.com
    const result = await fetchWithRedirectValidation('https://example.com', config);
    expect(result.allowed).toBe(false);
    expect(result.blockReason).toContain('downgrade');
  });
  
  it('blocks after max redirects', async () => {
    // Mock: infinite redirect loop
    const result = await fetchWithRedirectValidation('http://loop.test', config);
    expect(result.allowed).toBe(false);
    expect(result.blockReason).toContain('too many');
  });
});
```

## 7. Documentation Updates

Update `docs/configuration.md` with SSRF protection section explaining:
- Default-on protections
- How to disable specific checks if needed
- Security implications of disabling

## Acceptance Criteria

- [ ] `localhost` and variants blocked when `blockPrivateIps: true`
- [ ] DNS resolution performed before fetch; private IPs blocked
- [ ] Redirect chain validated per-hop
- [ ] All existing tests pass
- [ ] New SSRF bypass tests added and passing
- [ ] Config schema updated
- [ ] Documentation updated
