import {
  buildPublicSuffixHostWarning,
  isChildSubdomainHostKind,
  isExactOnlyHostKind,
  isIcannPublicSuffixDnsHost,
  isPublicSuffixDnsHost,
  isSingleLabelDnsHost,
  normalizeHostInput,
  type HostNormalizationWarning,
  type NormalizedHostKind,
} from "./host-normalization.ts";
import { isIpInRange, parseCidr, parseIpAddress, type IpRange } from "./ip-ranges.ts";

export interface NormalizedAllowListEntry {
  input: string;
  host: string;
  kind: NormalizedHostKind;
  // Set for an address range entry such as "172.16.0.0/12". host then holds the range text.
  range?: IpRange;
}

export interface NormalizedAllowListResult {
  entries: string[];
  normalizedEntries: NormalizedAllowListEntry[];
  warnings: HostNormalizationWarning[];
}

export interface HostMatchResult {
  allowed: boolean;
  host: string | null;
  matchedEntry: string | null;
  warnings: HostNormalizationWarning[];
}

export function normalizeAllowListEntries(entries: string[]): NormalizedAllowListResult {
  const normalizedEntries: NormalizedAllowListEntry[] = [];
  const warnings: HostNormalizationWarning[] = [];
  const seenHosts = new Set<string>();

  for (const entry of entries) {
    const range = parseCidr(entry);
    if (range) {
      if (!seenHosts.has(range.text)) normalizedEntries.push({ input: entry, host: range.text, kind: "ip", range });
      seenHosts.add(range.text);
      continue;
    }

    const result = normalizeHostInput(entry);
    warnings.push(...result.warnings);
    if (!result.host || !result.kind || seenHosts.has(result.host)) continue;
    // "com" would cover every site. A private-section suffix such as "s3.amazonaws.com" is a real host and
    // stays as an entry that matches only itself.
    if (isIcannPublicSuffixDnsHost(result.host, result.kind)) {
      warnings.push(buildPublicSuffixHostWarning(entry));
      continue;
    }

    seenHosts.add(result.host);
    normalizedEntries.push({ input: entry, host: result.host, kind: result.kind });
  }

  return {
    entries: normalizedEntries.map((entry) => entry.host),
    normalizedEntries,
    warnings,
  };
}

export function isHostAllowed(hostOrUrl: string, allowList: string[]): boolean {
  return matchAllowedHost(hostOrUrl, allowList).allowed;
}

export function matchAllowedHost(hostOrUrl: string, allowList: string[]): HostMatchResult {
  const requestHost = normalizeHostInput(hostOrUrl);
  const normalizedAllowList = normalizeAllowListEntries(allowList);
  const warnings = [...requestHost.warnings, ...normalizedAllowList.warnings];

  if (!requestHost.host || !requestHost.kind) {
    return {
      allowed: false,
      host: null,
      matchedEntry: null,
      warnings,
    };
  }

  const requestAddress = requestHost.kind === "ip" ? parseIpAddress(requestHost.host) : null;

  for (const allowEntry of normalizedAllowList.normalizedEntries) {
    const matches = allowEntry.range
      ? requestAddress !== null && isIpInRange(requestAddress, allowEntry.range)
      : doesAllowEntryMatchHost(requestHost.host, requestHost.kind, allowEntry.host, allowEntry.kind);
    if (!matches) continue;

    return {
      allowed: true,
      host: requestHost.host,
      matchedEntry: allowEntry.host,
      warnings,
    };
  }

  return {
    allowed: false,
    host: requestHost.host,
    matchedEntry: null,
    warnings,
  };
}

export function doesAllowEntryMatchHost(
  requestHost: string,
  requestKind: NormalizedHostKind,
  allowHost: string,
  allowKind: NormalizedHostKind,
): boolean {
  if (requestHost === allowHost) return true;
  if (isExactOnlyHostKind(allowKind) || isExactOnlyHostKind(requestKind)) return false;
  if (!isChildSubdomainHostKind(allowKind)) return false;
  if (isSingleLabelDnsHost(allowHost, allowKind)) return false;
  if (isPublicSuffixDnsHost(allowHost, allowKind)) return false;

  return requestHost.endsWith(`.${allowHost}`);
}
