import { normalizeHostInput } from "./host-normalization.ts";

// A network destination found in a command that is not one of the supported request CLIs.
export interface GenericDestination {
  rawTarget: string;
  // Null when the destination is written with a shell expansion and cannot be determined.
  host: string | null;
}

interface NetworkToolRules {
  // Single-letter options whose value is not a host, such as a port, a count, or a file name.
  // Leaving an option out is the safe direction: its value is then checked as a possible host.
  shortValueOptions: string;
  // Single-letter options whose value is itself a host, such as a jump host or proxy.
  hostValueOptions?: string;
  // Options matched as a whole token, for long options and for tools with multi-letter options such as "-oN".
  // When set together with exactOptionsOnly, single-dash tokens are never read as letter clusters.
  valueOptions?: readonly string[];
  exactOptionsOnly?: boolean;
  // "first": only the first positional is a host and the rest is a remote command.
  // "all": every positional that looks like a host counts.
  // "remote-path": positionals shaped "[user@]host:path" name a host.
  destinations: "all" | "first" | "remote-path";
}

interface ParsedToolArguments {
  positionals: string[];
  hostValues: string[];
}

const NO_VALUE_OPTIONS = "";
const NMAP_VALUE_OPTIONS = [
  "-p", "-e", "-g", "-oN", "-oX", "-oS", "-oG", "-oA", "-iL", "-iR", "--script", "--script-args", "--script-args-file",
  "--excludefile", "--top-ports", "--port-ratio", "--source-port", "--data", "--data-string", "--data-length", "--ttl", "--mtu",
  "--max-retries", "--host-timeout", "--scan-delay", "--max-scan-delay", "--min-rate", "--max-rate", "--min-parallelism",
  "--max-parallelism", "--min-hostgroup", "--max-hostgroup", "--min-rtt-timeout", "--max-rtt-timeout", "--initial-rtt-timeout",
  "--version-intensity", "--stylesheet", "--datadir", "--resume", "--spoof-mac", "--ip-options",
];
const NCAT_VALUE_OPTIONS = [
  "--exec", "--sh-exec", "--lua-exec", "--source-port", "--wait", "--idle-timeout", "--delay", "--max-conns", "--output",
  "--hex-dump", "--proxy-auth", "--proxy-type", "--ssl-cert", "--ssl-key", "--ssl-trustfile", "--ssl-ciphers", "--allowfile", "--denyfile",
];
const MTR_VALUE_OPTIONS = ["--report-cycles", "--interval", "--psize", "--port", "--timeout", "--first-ttl", "--max-ttl", "--filename", "--order"];
const TRACEROUTE_VALUE_OPTIONS = ["--first", "--max-hops", "--port", "--queries", "--wait", "--interface", "--sport", "--sim-queries"];
const NETWORK_TOOL_RULES: ReadonlyMap<string, NetworkToolRules> = new Map<string, NetworkToolRules>([
  ["ssh", { shortValueOptions: "BbcDEeFIiLlmOopQRSw", hostValueOptions: "JW", destinations: "first" }],
  ["mosh", { shortValueOptions: "p", destinations: "first" }],
  ["scp", { shortValueOptions: "cDFilLoPSX", hostValueOptions: "J", destinations: "remote-path" }],
  ["rsync", { shortValueOptions: "eBTfM", destinations: "remote-path" }],
  ["sftp", { shortValueOptions: "BbcDFilLoPRSsX", hostValueOptions: "J", destinations: "all" }],
  ["nc", { shortValueOptions: "IiOPpqsTVwX", hostValueOptions: "x", destinations: "all" }],
  ["ncat", { shortValueOptions: "cedgGimopsw", valueOptions: NCAT_VALUE_OPTIONS, destinations: "all" }],
  ["netcat", { shortValueOptions: "IiOPpqsTVwX", hostValueOptions: "x", destinations: "all" }],
  ["telnet", { shortValueOptions: "beklnSX", destinations: "all" }],
  ["ftp", { shortValueOptions: "NoPrsTqx", destinations: "all" }],
  ["ping", { shortValueOptions: "cGghIiklMmPpQSsTtWwz", destinations: "all" }],
  ["ping6", { shortValueOptions: "cGghIiklMmPpQSsTtWwz", destinations: "all" }],
  ["traceroute", { shortValueOptions: "fimNpqstwz", hostValueOptions: "g", valueOptions: TRACEROUTE_VALUE_OPTIONS, destinations: "all" }],
  ["tracepath", { shortValueOptions: "lmp", destinations: "all" }],
  ["mtr", { shortValueOptions: "FoyZfiIcsBQmUPLM", hostValueOptions: "a", valueOptions: MTR_VALUE_OPTIONS, destinations: "all" }],
  ["dig", { shortValueOptions: "cfkpqty", hostValueOptions: "bx", destinations: "all" }],
  ["nslookup", { shortValueOptions: NO_VALUE_OPTIONS, destinations: "all" }],
  ["host", { shortValueOptions: "cmNRtW", destinations: "all" }],
  ["whois", { shortValueOptions: "p", hostValueOptions: "h", destinations: "all" }],
  ["nmap", { shortValueOptions: NO_VALUE_OPTIONS, valueOptions: NMAP_VALUE_OPTIONS, exactOptionsOnly: true, destinations: "all" }],
]);
const SHELL_EXPANSION_PATTERN = /[`$]/u;
// "file" and "unix" URLs name local paths and sockets; "res" and "user" are Godot project and user-data paths.
// Any other scheme is checked, so an unknown one such as "weird+ssh://host" still names a destination.
const LOCAL_URL_SCHEMES = new Set(["file", "unix", "res", "user"]);
const URL_PATTERN = /(?<![a-z0-9+.-])([a-z][a-z0-9+.-]*):\/\/[^\s'"<>()\\,;]+/giu;
const IPV4_PATTERN = /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])/gu;
// "git@host:team/repo.git" and other "user@host:path" remotes.
const USER_AT_HOST_PATH_PATTERN = /^[^@/:\s=]+@([^@/:\s]+):(?!\/\/)/u;
// The wildcard bind address is a listening address, not a destination.
const WILDCARD_BIND_ADDRESS = "0.0.0.0";
const SOCAT_ADDRESS_PATTERN = /(?:^|[\s,!])(?:tcp|tcp4|tcp6|udp|udp4|udp6|ssl|openssl|sctp|socks4a?|proxy)(?:-connect|-sendto|-datagram)?:([^:,\s]+):/giu;

// Finds destinations in any command: URLs with a scheme and IPv4 addresses anywhere in the tokens, plus
// the host arguments of networking tools such as ssh, scp, and nc.
export function collectGenericDestinations(tokens: string[], commandIndex: number | null): GenericDestination[] {
  const destinations = new Map<string, GenericDestination>();
  const add = (rawTarget: string, host: string | null): void => {
    const key = host ?? `\0${rawTarget}`;
    if (!destinations.has(key)) destinations.set(key, { rawTarget, host });
  };

  for (const token of tokens) {
    collectUrlDestinations(token, add);
    collectIpv4Destinations(token, add);

    const remoteHost = USER_AT_HOST_PATH_PATTERN.exec(token)?.[1];
    if (remoteHost) addHostTarget(token, remoteHost, add);
  }
  if (commandIndex !== null) collectNetworkToolDestinations(tokens, commandIndex, add);

  return [...destinations.values()];
}

// The scheme and host of a target when no shell expansion touches them, as in "https://host/$path".
export function extractStaticHostPrefix(token: string): string | null {
  const scheme = /^[a-z][a-z0-9+.-]*:\/\//iu.exec(token)?.[0] ?? "";
  const authority = token.slice(scheme.length).split(/[/?#]/u)[0] ?? "";
  const host = authority.includes("@") || authority.startsWith("[") ? authority : authority.replace(/:[^:]*$/u, "");
  if (host.length === 0 || SHELL_EXPANSION_PATTERN.test(host)) return null;

  return `${scheme}${host}`;
}

type AddDestination = (rawTarget: string, host: string | null) => void;

function collectUrlDestinations(token: string, add: AddDestination): void {
  for (const match of token.matchAll(URL_PATTERN)) {
    const url = match[0];
    if (LOCAL_URL_SCHEMES.has((match[1] ?? "").toLowerCase())) continue;

    addHostTarget(url, url, add);
  }
}

function collectIpv4Destinations(token: string, add: AddDestination): void {
  for (const match of token.matchAll(IPV4_PATTERN)) {
    const address = match[0];
    if (address === WILDCARD_BIND_ADDRESS) continue;
    if (address.split(".").every((octet) => Number(octet) <= 255)) addHostTarget(address, address, add);
  }
}

function collectNetworkToolDestinations(tokens: string[], commandIndex: number, add: AddDestination): void {
  const commandName = (tokens[commandIndex] ?? "").split("/").pop()?.toLowerCase() ?? "";
  const argumentsAfterCommand = tokens.slice(commandIndex + 1);

  if (commandName === "socat") {
    for (const match of argumentsAfterCommand.join(" ").matchAll(SOCAT_ADDRESS_PATTERN)) addHostTarget(match[1] ?? "", match[1] ?? "", add);
    return;
  }
  if (commandName === "openssl") {
    argumentsAfterCommand.forEach((token, index) => {
      if (token === "-connect") addHostArgument(argumentsAfterCommand[index + 1] ?? "", add);
    });
    return;
  }

  const rules = NETWORK_TOOL_RULES.get(commandName);
  if (!rules) return;

  const { positionals, hostValues } = parseToolArguments(argumentsAfterCommand, rules);
  for (const hostValue of hostValues.flatMap((value) => value.split(","))) addHostArgument(hostValue, add);

  if (rules.destinations === "remote-path") {
    for (const positional of positionals) addRemotePathHost(positional, add);
    return;
  }

  const candidates = rules.destinations === "first" ? positionals.slice(0, 1) : positionals.filter(isPossibleHostArgument);
  candidates.forEach((positional, index) => {
    // The first positional is the destination even without a dot, as in an ssh config alias.
    if (index === 0 || SHELL_EXPANSION_PATTERN.test(positional) || /[.:]/u.test(positional)) addHostArgument(positional, add);
  });
}

function parseToolArguments(tokens: string[], rules: NetworkToolRules): ParsedToolArguments {
  const parsed: ParsedToolArguments = { positionals: [], hostValues: [] };
  let tokenIndex = 0;

  while (tokenIndex < tokens.length) {
    const token = tokens[tokenIndex] ?? "";
    tokenIndex += 1;
    if (token === "--") {
      parsed.positionals.push(...tokens.slice(tokenIndex));
      break;
    }
    if (!/^[-+]./u.test(token)) {
      parsed.positionals.push(token);
      continue;
    }
    if (rules.valueOptions?.includes(token)) {
      tokenIndex += 1;
      continue;
    }
    if (rules.exactOptionsOnly || !token.startsWith("-") || token.startsWith("--")) continue;

    tokenIndex += readShortOptionCluster(token, tokens[tokenIndex], rules, parsed.hostValues);
  }

  return parsed;
}

// Reads "-vp 22" the way getopt does: the first value-taking letter ends the cluster, and its value is the
// rest of the token ("-p22") or the next token ("-p 22"). Returns how many following tokens were consumed.
function readShortOptionCluster(token: string, nextToken: string | undefined, rules: NetworkToolRules, hostValues: string[]): number {
  const letters = token.slice(1);

  for (let index = 0; index < letters.length; index += 1) {
    const letter = letters[index] ?? "";
    const isHostValue = rules.hostValueOptions?.includes(letter) ?? false;
    if (!isHostValue && !rules.shortValueOptions.includes(letter)) continue;

    const inlineValue = letters.slice(index + 1);
    if (isHostValue) hostValues.push(inlineValue.length > 0 ? inlineValue : (nextToken ?? ""));

    return inlineValue.length > 0 ? 0 : 1;
  }

  return 0;
}

function isPossibleHostArgument(token: string): boolean {
  return !/^\d+$/u.test(token) && !token.includes("/") && !token.includes("=");
}

// "[user@]host:path", but not "./local:file", "/abs:file", or "scheme://".
function addRemotePathHost(token: string, add: AddDestination): void {
  if (/^[./~]/u.test(token) || token.includes("://")) return;

  const host = /^(?:[^@/:\s]+@)?([^/:\s]+):/u.exec(token)?.[1];
  if (host) addHostArgument(host, add);
}

// "user@host", "host:port", and dig's "@server" all name a host.
function addHostArgument(token: string, add: AddDestination): void {
  const withoutUser = token.replace(/^@/u, "").replace(/^[^@/]*@/u, "");
  if (withoutUser.length === 0 || /^\d+$/u.test(withoutUser)) return;

  addHostTarget(token, withoutUser, add);
}

function addHostTarget(rawTarget: string, target: string, add: AddDestination): void {
  if (SHELL_EXPANSION_PATTERN.test(target)) {
    const staticPrefix = extractStaticHostPrefix(target);
    if (staticPrefix === null) {
      add(rawTarget, null);
      return;
    }

    addNormalizedHost(rawTarget, staticPrefix, add);
    return;
  }

  addNormalizedHost(rawTarget, target, add);
}

function addNormalizedHost(rawTarget: string, target: string, add: AddDestination): void {
  const host = normalizeHostInput(target).host ?? normalizeHostInput(target.replace(/:[^:\]]*$/u, "")).host;
  if (host) add(rawTarget, host);
}
