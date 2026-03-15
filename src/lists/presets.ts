import { AI_DOMAINS } from './domains-ai';
import { CLOUD_DOMAINS } from './domains-cloud';
import { CODE_DOMAINS } from './domains-code';
import { DOCS_DOMAINS } from './domains-docs';
import { PACKAGE_DOMAINS } from './domains-packages';
import { REFERENCE_DOMAINS } from './domains-reference';
import { THREATS_BLOCKLIST } from './blocklist-threats';

export type PresetLogger = {
  warn?: (message: string) => void;
};

function dedupe(values: readonly string[]): string[] {
  return Array.from(new Set(values));
}

export const PRESETS: Record<string, string[]> = {
  minimal: [
    'docs.python.org',
    'developer.mozilla.org',
    'en.wikipedia.org',
    'github.com',
    'stackoverflow.com',
  ],
  docs: [...DOCS_DOMAINS],
  code: [...CODE_DOMAINS],
  packages: [...PACKAGE_DOMAINS],
  reference: [...REFERENCE_DOMAINS],
  cloud: [...CLOUD_DOMAINS],
  ai: [...AI_DOMAINS],
  developer: dedupe([...DOCS_DOMAINS, ...CODE_DOMAINS, ...PACKAGE_DOMAINS, ...REFERENCE_DOMAINS]),
};

PRESETS.enterprise = dedupe([...PRESETS.developer, ...CLOUD_DOMAINS]);

export const BLOCKLIST_PRESETS: Record<string, string[]> = {
  threats: [...THREATS_BLOCKLIST],
};

function resolvePresetEntries(
  value: string | string[] | undefined,
  presets: Record<string, string[]>,
  presetType: 'allowlist' | 'blocklist',
  logger?: PresetLogger
): string[] {
  if (!value) {
    return [];
  }

  const input = typeof value === 'string' ? [value] : value;
  const resolved: string[] = [];

  for (const rawEntry of input) {
    const entry = rawEntry.trim().toLowerCase();
    if (!entry) {
      continue;
    }

    if (!entry.startsWith('preset:')) {
      resolved.push(entry);
      continue;
    }

    const presetName = entry.slice('preset:'.length);
    const presetDomains = presets[presetName];
    if (!presetDomains) {
      logger?.warn?.(`[url-guard] Unknown ${presetType} preset: ${presetName}`);
      continue;
    }

    resolved.push(...presetDomains);
  }

  return dedupe(resolved);
}

export function resolveAllowlist(
  allowlist: string | string[] | undefined,
  logger?: PresetLogger
): string[] {
  return resolvePresetEntries(allowlist, PRESETS, 'allowlist', logger);
}

export function resolveBlocklist(
  blocklist: string | string[] | undefined,
  logger?: PresetLogger
): string[] {
  return resolvePresetEntries(blocklist, BLOCKLIST_PRESETS, 'blocklist', logger);
}
