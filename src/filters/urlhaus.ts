import type { FeedSignal } from '../types';

export interface UrlhausLookupResult {
  listed: boolean;
  unavailable: boolean;
  reason?: string;
  feedSignals?: FeedSignal[];
}

const URLHAUS_LOOKUP_ENDPOINT = 'https://urlhaus-api.abuse.ch/v1/url/';
const URLHAUS_TIMEOUT_MS = 5000;

function getSpamhausCategory(payload: Record<string, unknown>): string | null {
  const blacklists = payload.blacklists;
  if (!blacklists || typeof blacklists !== 'object') {
    return null;
  }

  const spamhaus = (blacklists as Record<string, unknown>).spamhaus_dbl;
  if (!spamhaus) {
    return null;
  }

  if (typeof spamhaus === 'string') {
    const category = spamhaus.trim().toLowerCase();
    return category.length > 0 ? category : null;
  }

  if (typeof spamhaus === 'object') {
    const candidate = (spamhaus as Record<string, unknown>).category;
    if (typeof candidate === 'string') {
      const category = candidate.trim().toLowerCase();
      return category.length > 0 ? category : null;
    }
  }

  return null;
}

export async function lookupUrlhaus(url: string): Promise<UrlhausLookupResult> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), URLHAUS_TIMEOUT_MS);

  try {
    const body = new URLSearchParams({ url });
    const response = await fetch(URLHAUS_LOOKUP_ENDPOINT, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body,
      signal: controller.signal,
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
      blacklists?: Record<string, unknown>;
    };

    const urlStatus = payload.url_status?.toLowerCase();
    const listed =
      payload.query_status === 'ok' || urlStatus === 'online' || urlStatus === 'offline';
    const feedSignals: FeedSignal[] = [];

    if (listed && (urlStatus === 'online' || urlStatus === 'offline')) {
      feedSignals.push({
        feed: 'urlhaus',
        category: urlStatus,
        reason: payload.threat ?? `urlhaus ${urlStatus}`,
      });
    }

    const spamhausCategory = getSpamhausCategory(payload as Record<string, unknown>);
    if (spamhausCategory) {
      feedSignals.push({
        feed: 'spamhaus',
        category: spamhausCategory,
        reason: `spamhaus_dbl ${spamhausCategory}`,
      });
    }

    return {
      listed,
      unavailable: false,
      reason: listed ? (payload.threat ?? 'listed by URLhaus') : undefined,
      ...(feedSignals.length > 0 ? { feedSignals } : {}),
    };
  } catch (error) {
    if (error instanceof Error && error.name === 'AbortError') {
      return { listed: false, unavailable: true, reason: 'urlhaus lookup timed out' };
    }

    return { listed: false, unavailable: true, reason: 'urlhaus lookup unavailable' };
  } finally {
    clearTimeout(timeout);
  }
}
