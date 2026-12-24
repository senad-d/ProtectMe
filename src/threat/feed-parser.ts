import { isIP } from "node:net";
import { domainToASCII } from "node:url";

import { getPublicSuffix } from "tldts";

import { normalizeHostInput } from "../policy/host-normalization.ts";
import { formatIpAddress, isIpInRange, overlapsNonPublicRange, parseCidr, parseIpAddress, type IpRange } from "../policy/ip-ranges.ts";

// The hosts one feed lists, as text. Ranges are written "address/prefix".
export interface ThreatFeedEntries {
  domains: string[];
  addresses: string[];
  ranges: string[];
}

export interface ParsedThreatFeed extends ThreatFeedEntries {
  // True when the list held more entries than the limit and the rest was dropped.
  truncated: boolean;
}

// One feed, ready for lookups.
export interface ThreatFeedIndex {
  name: string;
  domains: ReadonlySet<string>;
  addresses: ReadonlySet<string>;
  ranges: readonly IpRange[];
}

export interface ThreatFeedMatch {
  feed: string;
  // The listed domain, address, or range that covers the host.
  entry: string;
}

const COMMENT_LINE_PATTERN = /^(?:[#;!]|\/\/)/u;
// The address column of a hosts file line, as in "0.0.0.0 bad.example".
const HOSTS_FILE_ADDRESSES = new Set(["0.0.0.0", "127.0.0.1", "::", "::1", "0"]);
const LOCAL_HOST_NAMES = new Set(["localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback"]);
const DOMAIN_PATTERN = /^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/u;
const IPV4_WITH_PORT_PATTERN = /^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/u;
const URL_SCHEME_PATTERN = /^[a-z][a-z0-9+.-]*:\/\//iu;
// A range wider than this names a large part of the internet, which no threat list means.
const MIN_IPV4_PREFIX = 8;
const MIN_IPV6_PREFIX = 16;
// The prefix length of "::ffff:0:0/96", the block that holds every IPv4-mapped address.
const IPV4_MAPPED_PREFIX = 96;

/**
 * Reads a blocklist in any of the common plain-text shapes, one entry per line: a domain, an address, a range,
 * a hosts file line ("0.0.0.0 bad.example"), an adblock rule ("||bad.example^"), or a URL without a path.
 * A URL with a path lists one page, not a host, and is skipped. Loopback, private, and reserved addresses are
 * skipped too: a list of known bad hosts must never block the local network.
 */
export function parseThreatFeedText(text: string, maxEntries: number): ParsedThreatFeed {
  const entries = { domain: new Set<string>(), address: new Set<string>(), range: new Set<string>() };
  let entryCount = 0;
  let truncated = false;

  for (const line of text.split("\n")) {
    for (const value of readFeedLineValues(line)) {
      const entry = readFeedEntry(value);
      if (!entry || entries[entry.kind].has(entry.text)) continue;
      // Only an entry that does not fit makes the list cut short: a trailing comment or blank line does not.
      if (entryCount >= maxEntries) {
        truncated = true;
        break;
      }

      entries[entry.kind].add(entry.text);
      entryCount += 1;
    }
    if (truncated) break;
  }

  return { domains: [...entries.domain], addresses: [...entries.address], ranges: [...entries.range], truncated };
}

export function buildThreatFeedIndex(name: string, entries: ThreatFeedEntries): ThreatFeedIndex {
  return {
    name,
    domains: new Set(entries.domains),
    addresses: new Set(entries.addresses),
    ranges: entries.ranges.map(parseCidr).filter((range): range is IpRange => range !== null),
  };
}

// The first feed that lists the host. A listed domain covers its subdomains. A public suffix such as "com" or
// "pages.dev" never matches, so one bad entry cannot block every site under it.
export function findThreatFeedMatch(hostOrUrl: string, indexes: readonly ThreatFeedIndex[]): ThreatFeedMatch | null {
  const { host, kind } = normalizeHostInput(hostOrUrl);
  if (!host || !kind || kind === "localhost" || indexes.length === 0) return null;

  return kind === "ip" ? findAddressMatch(host, indexes) : findDomainMatch(host, indexes);
}

function findAddressMatch(host: string, indexes: readonly ThreatFeedIndex[]): ThreatFeedMatch | null {
  const address = parseIpAddress(host);
  if (!address) return null;

  for (const index of indexes) {
    if (index.addresses.has(host)) return { feed: index.name, entry: host };

    const range = index.ranges.find((candidate) => isIpInRange(address, candidate));
    if (range) return { feed: index.name, entry: range.text };
  }

  return null;
}

function findDomainMatch(host: string, indexes: readonly ThreatFeedIndex[]): ThreatFeedMatch | null {
  const publicSuffix = readPublicSuffix(host);
  let candidate = host;

  while (candidate !== publicSuffix && candidate.includes(".")) {
    for (const index of indexes) {
      if (index.domains.has(candidate)) return { feed: index.name, entry: candidate };
    }

    candidate = candidate.slice(candidate.indexOf(".") + 1);
  }

  return null;
}

function readPublicSuffix(host: string): string | null {
  try {
    return getPublicSuffix(host, { allowPrivateDomains: true, detectIp: false, extractHostname: false, validateHostname: true });
  } catch {
    return null;
  }
}

// The entries of one line: one, or every name of a hosts file line such as "0.0.0.0 a.example b.example".
function readFeedLineValues(line: string): string[] {
  const content = line.trim().replace(/^\uFEFF/u, "");
  if (content.length === 0 || COMMENT_LINE_PATTERN.test(content)) return [];

  const commentIndex = content.search(/(?<=\s)[#;]/u);
  const entries = commentIndex === -1 ? content : content.slice(0, commentIndex).trimEnd();
  const [first = "", ...rest] = entries.split(/\s+/u);
  const values = rest.length > 0 && HOSTS_FILE_ADDRESSES.has(first) ? rest : [first];

  return values.map((value) => {
    const caret = value.indexOf("^");
    const entry = caret === -1 ? value : value.slice(0, caret);

    return entry.replace(/^\|\|/u, "").replace(/^\*\./u, "").toLowerCase();
  });
}

function readFeedEntry(value: string): { kind: "domain" | "address" | "range"; text: string } | null {
  const host = URL_SCHEME_PATTERN.test(value) ? readWholeHostUrl(value) : value;
  if (host === null || host.length === 0) return null;

  if (host.includes("/")) {
    const range = readPublicRange(host);

    return range ? { kind: "range", text: range.text } : null;
  }

  const addressText = IPV4_WITH_PORT_PATTERN.exec(host)?.[1] ?? host.replace(/^\[(.*)\]$/u, "$1");
  if (isIP(addressText) !== 0) {
    const address = readPublicAddress(addressText);

    return address ? { kind: "address", text: address } : null;
  }

  const domain = readDomain(host);

  return domain ? { kind: "domain", text: domain } : null;
}

// "https://bad.example/" lists the host. "https://shared.example/user/page" lists one page of a host others use.
function readWholeHostUrl(value: string): string | null {
  try {
    const url = new URL(value);

    return (url.pathname === "/" || url.pathname === "") && url.search === "" ? url.hostname : null;
  } catch {
    return null;
  }
}

// The address the way a request host is written: one spelling per IPv6 address, and an IPv4-mapped address as IPv4.
function readPublicAddress(addressText: string): string | null {
  const host = normalizeHostInput(addressText).host;
  const address = host ? parseIpAddress(host) : null;
  if (!address) return null;

  const prefix = address.version === 4 ? 32 : 128;
  const range = parseCidr(`${formatIpAddress(address)}/${prefix}`);

  return range && !overlapsNonPublicRange(range) ? host : null;
}

function readPublicRange(text: string): IpRange | null {
  const written = parseCidr(text);
  const range = written ? (convertMappedRange(written) ?? written) : null;
  if (!range) return null;

  const prefix = Number(range.text.slice(range.text.lastIndexOf("/") + 1));

  const minimumPrefix = range.version === 4 ? MIN_IPV4_PREFIX : MIN_IPV6_PREFIX;

  return prefix >= minimumPrefix && !overlapsNonPublicRange(range) ? range : null;
}

// "::ffff:1.2.3.0/120" is the IPv4 range "1.2.3.0/24": a request to an IPv4-mapped address is checked as IPv4.
function convertMappedRange(range: IpRange): IpRange | null {
  const prefix = Number(range.text.slice(range.text.lastIndexOf("/") + 1));
  if (range.version !== 6 || prefix < IPV4_MAPPED_PREFIX || range.start >> 32n !== 0xffffn) return null;

  return parseCidr(`${formatIpAddress({ version: 4, value: range.start & 0xffffffffn })}/${prefix - IPV4_MAPPED_PREFIX}`);
}

function readDomain(value: string): string | null {
  const withoutDot = value.endsWith(".") ? value.slice(0, -1) : value;
  // eslint-disable-next-line no-control-regex -- a non-ASCII name is converted to its punycode form first.
  const ascii = /[^\x00-\x7f]/u.test(withoutDot) ? domainToASCII(withoutDot) : withoutDot;

  return DOMAIN_PATTERN.test(ascii) && !LOCAL_HOST_NAMES.has(ascii) ? ascii : null;
}
