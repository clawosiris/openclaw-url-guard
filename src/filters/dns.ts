import { lookup } from 'dns/promises';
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
    const addresses = await Promise.race([
      lookup(hostname, { all: true }),
      new Promise<never>((_, reject) => {
        setTimeout(() => reject(new Error('DNS resolution timed out')), timeoutMs);
      }),
    ]);

    for (const addr of addresses) {
      if (isPrivateIp(addr.address)) {
        return {
          allowed: false,
          addresses: addresses.map((value) => value.address),
          blockedAddress: addr.address,
        };
      }
    }

    return { allowed: true, addresses: addresses.map((value) => value.address) };
  } catch (error) {
    return {
      allowed: false,
      error: error instanceof Error ? error.message : 'DNS resolution failed',
    };
  }
}
