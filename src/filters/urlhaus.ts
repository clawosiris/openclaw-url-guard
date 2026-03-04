export interface UrlhausLookupResult {
  listed: boolean;
  unavailable: boolean;
  reason?: string;
}

const URLHAUS_LOOKUP_ENDPOINT = 'https://urlhaus-api.abuse.ch/v1/url/';

export async function lookupUrlhaus(url: string): Promise<UrlhausLookupResult> {
  try {
    const body = new URLSearchParams({ url });
    const response = await fetch(URLHAUS_LOOKUP_ENDPOINT, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body,
    });

    if (!response.ok) {
      return {
        listed: false,
        unavailable: true,
        reason: `urlhaus lookup failed (${response.status})`,
      };
    }

    const payload = (await response.json()) as {
      query_status?: string;
      url_status?: string;
      threat?: string;
    };

    const listed = payload.query_status === 'ok' || payload.url_status === 'online';
    return {
      listed,
      unavailable: false,
      reason: listed ? (payload.threat ?? 'listed by URLhaus') : undefined,
    };
  } catch {
    return { listed: false, unavailable: true, reason: 'urlhaus lookup unavailable' };
  }
}
