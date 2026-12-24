import { isIP } from "node:net";

export interface IpAddress {
  version: 4 | 6;
  value: bigint;
}

export interface IpRange {
  version: 4 | 6;
  start: bigint;
  end: bigint;
  // The network address and prefix length, such as "172.16.0.0/12".
  text: string;
}

const IPV4_BITS = 32;
const IPV6_BITS = 128;
// Loopback, private, link-local, shared, documentation, multicast, and reserved space. None of it is a public
// internet destination, so a list of known bad hosts has no business naming it.
const NON_PUBLIC_CIDRS = [
  "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
  "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "::/127", "fc00::/7", "fe80::/10",
  "ff00::/8", "2001:db8::/32",
];
let nonPublicRanges: IpRange[] | null = null;

export function parseIpAddress(text: string): IpAddress | null {
  const version = isIP(text);
  if (version === 4) return { version: 4, value: parseIpv4Value(text) };
  if (version === 6) return parseIpv6Address(text);

  return null;
}

// Reads "address/prefix". The address is masked, so "10.1.2.3/8" is the range "10.0.0.0/8".
export function parseCidr(text: string): IpRange | null {
  const match = /^([^/\s]+)\/(\d{1,3})$/u.exec(text.trim());
  const address = match ? parseIpAddress(match[1] ?? "") : null;
  if (!match || !address) return null;

  const bits = address.version === 4 ? IPV4_BITS : IPV6_BITS;
  const prefix = Number(match[2]);
  if (prefix > bits) return null;

  const hostMask = (1n << BigInt(bits - prefix)) - 1n;
  const start = address.value & ~hostMask;

  return { version: address.version, start, end: start | hostMask, text: `${formatIpAddress({ version: address.version, value: start })}/${prefix}` };
}

export function isIpInRange(address: IpAddress, range: IpRange): boolean {
  return address.version === range.version && address.value >= range.start && address.value <= range.end;
}

// True when a range touches loopback, private, link-local, multicast, documentation, or reserved space.
export function overlapsNonPublicRange(range: IpRange): boolean {
  nonPublicRanges ??= NON_PUBLIC_CIDRS.map(parseCidr).filter((entry): entry is IpRange => entry !== null);

  return nonPublicRanges.some((reserved) => reserved.version === range.version && range.start <= reserved.end && reserved.start <= range.end);
}

export function formatIpAddress(address: IpAddress): string {
  if (address.version === 4) {
    return [24n, 16n, 8n, 0n].map((shift) => String((address.value >> shift) & 255n)).join(".");
  }

  const groups: string[] = [];
  for (let shift = 112n; shift >= 0n; shift -= 16n) groups.push(((address.value >> shift) & 0xffffn).toString(16));

  return canonicalizeIpv6(groups.join(":")) ?? groups.join(":");
}

function parseIpv4Value(text: string): bigint {
  return text.split(".").reduce((value, octet) => (value << 8n) | BigInt(Number(octet)), 0n);
}

function parseIpv6Address(text: string): IpAddress | null {
  const canonical = canonicalizeIpv6(text);
  if (!canonical) return null;

  const [head = "", tail] = canonical.split("::");
  const headGroups = head.length > 0 ? head.split(":") : [];
  const tailGroups = tail !== undefined && tail.length > 0 ? tail.split(":") : [];
  const missing = tail === undefined ? 0 : 8 - headGroups.length - tailGroups.length;
  const groups = [...headGroups, ...new Array<string>(Math.max(0, missing)).fill("0"), ...tailGroups];
  if (groups.length !== 8) return null;

  return { version: 6, value: groups.reduce((value, group) => (value << 16n) | BigInt(Number.parseInt(group, 16)), 0n) };
}

// The URL parser writes every IPv6 address one way: lower case, hex groups only, and the longest zero run as "::".
function canonicalizeIpv6(text: string): string | null {
  try {
    return new URL(`http://[${text}]/`).hostname.slice(1, -1);
  } catch {
    return null;
  }
}
