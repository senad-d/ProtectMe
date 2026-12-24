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
  // The single-letter option that takes an ssh config line, as in "-o HostName=real.example".
  configOption?: string;
  // "first": only the first positional is a host and the rest is a remote command.
  // "all": every positional that looks like a host counts.
  // "remote-path": positionals shaped "[user@]host:path" name a host.
  destinations: "all" | "first" | "remote-path";
}

interface ParsedToolArguments {
  positionals: string[];
  hostValues: string[];
  configValues: string[];
}

// The host of a candidate whose destination cannot be read. No host entry can match it.
export const UNSUPPORTED_NETWORK_OPTION_HOST = "unsupported static network option";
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
  ["ssh", { shortValueOptions: "BbcDEeFIiLlmOopQRSw", hostValueOptions: "JW", configOption: "o", destinations: "first" }],
  ["mosh", { shortValueOptions: "p", destinations: "first" }],
  ["scp", { shortValueOptions: "cDFilLoPSX", hostValueOptions: "J", configOption: "o", destinations: "remote-path" }],
  ["rsync", { shortValueOptions: "eBTfM", destinations: "remote-path" }],
  ["sftp", { shortValueOptions: "BbcDFilLoPRSsX", hostValueOptions: "J", configOption: "o", destinations: "all" }],
  ["nc", { shortValueOptions: "IiOPpqsTVwX", hostValueOptions: "x", destinations: "all" }],
  ["ncat", { shortValueOptions: "cedgGimopsw", valueOptions: NCAT_VALUE_OPTIONS, destinations: "all" }],
  ["netcat", { shortValueOptions: "IiOPpqsTVwX", hostValueOptions: "x", destinations: "all" }],
  ["telnet", { shortValueOptions: "beklnSX", destinations: "all" }],
  ["ftp", { shortValueOptions: "NoPrsTqx", destinations: "all" }],
  ["ping", { shortValueOptions: "cGghIiklMmPpQSsTtWwz", destinations: "all" }],
  ["ping6", { shortValueOptions: "cGghIiklMmPpQSsTtWwz", destinations: "all" }],
  ["traceroute", { shortValueOptions: "fimNpqstwz", hostValueOptions: "g", valueOptions: TRACEROUTE_VALUE_OPTIONS, destinations: "all" }],
  ["tracepath", { shortValueOptions: "lmp", destinations: "all" }],
  // The Windows tools. Their "ping" reads "-t" and "-n" differently, so the PowerShell scan asks for it by this name.
  ["ping:windows", { shortValueOptions: "nlwivrsSc", hostValueOptions: "jk", destinations: "all" }],
  ["tracert", { shortValueOptions: "hwS", hostValueOptions: "j", destinations: "all" }],
  ["pathping", { shortValueOptions: "hipqw", hostValueOptions: "g", destinations: "all" }],
  ["mtr", { shortValueOptions: "FoyZfiIcsBQmUPLM", hostValueOptions: "a", valueOptions: MTR_VALUE_OPTIONS, destinations: "all" }],
  ["dig", { shortValueOptions: "cfkpqty", hostValueOptions: "bx", destinations: "all" }],
  ["nslookup", { shortValueOptions: NO_VALUE_OPTIONS, destinations: "all" }],
  ["host", { shortValueOptions: "cmNRtW", destinations: "all" }],
  ["whois", { shortValueOptions: "p", hostValueOptions: "h", destinations: "all" }],
  ["nmap", { shortValueOptions: NO_VALUE_OPTIONS, valueOptions: NMAP_VALUE_OPTIONS, exactOptionsOnly: true, destinations: "all" }],
]);
const SHELL_EXPANSION_PATTERN = /[`$]/u;
// curl expands every "{...}" and "[1-3]" itself, quoted or not.
const URL_GLOB_PATTERN = /[{}*]/u;
const BRACKETED_IPV6_PATTERN = /^\[[0-9A-Fa-f:.%]+\](?::\d*)?$/u;
const URL_SCHEME_PATTERN = /^[a-z][a-z0-9+.-]*:\/\//iu;
// Where the text of a URL ends inside a longer word, such as an inline script.
const URL_TEXT_END_PATTERN = /[\s'"<>();]/u;
// "sqlite:///dev.db" and "postgres:///app" name a local file or socket: the host part is empty.
const HOSTLESS_URL_PATTERN = /^[a-z][a-z0-9+.-]*:\/\/(?:\/|$)/iu;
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
// Bash opens a socket for "/dev/tcp/host/port" and "/dev/udp/host/port" in a redirection.
const SOCKET_DEVICE_PATTERN = /\/dev\/(?:tcp|udp)\/([^/\s'"]+)\/[^/\s'"]*/gu;
// "https_proxy=host:3128", "http.proxy=host:3128", and "--proxy=host:3128" send requests through that host.
const PROXY_ASSIGNMENT_PATTERN = /^-{0,2}([A-Za-z][\w.-]*)=(.+)$/su;
// The names that set a proxy: the environment variables, their npm spelling, git's config keys, and the options.
// "kube-proxy=v1.28.2" and "image.proxy=repo/img" are not among them.
const PROXY_ENV_NAME_PATTERN = /^(?:(?:npm_config_)?(?:https?|all|ftp|rsync|socks5?h?)[_-])?proxy$/u;
const PROXY_CONFIG_NAMES = new Set(["http.proxy", "https.proxy", "proxy-server"]);
const PROXY_OPTION_PATTERN = /^--(?:(?:https?|all|socks5?h?)-)?proxy$|^--proxy-server$/iu;
const BROWSER_PAGE_SUBCOMMANDS = new Set(["open", "goto", "navigate"]);
// "about:blank" and a "data:" page are not on the network.
const BROWSER_LOCAL_PAGE_PATTERN = /^(?:about|data|file|chrome|blob|javascript|view-source):/iu;
// "host:path" as git reads a repository argument: no slash before the colon, and not a Windows drive letter.
const SCP_STYLE_REMOTE_PATTERN = /^([A-Za-z0-9][A-Za-z0-9.-]+):(?!\/\/)\S+$/u;
const GIT_GLOBAL_VALUE_OPTIONS = new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"]);
const GIT_FETCH_VALUE_OPTIONS = [
  "-j", "-o", "--jobs", "--depth", "--deepen", "--shallow-since", "--shallow-exclude", "--upload-pack", "--refmap", "--negotiation-tip",
  "--server-option", "--filter",
];
// Subcommands whose first positional is the repository, with the options that take a separate value before it.
const GIT_REPOSITORY_SUBCOMMAND_VALUE_OPTIONS: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  [
    "clone",
    new Set([
      "-b", "-o", "-u", "-c", "-j", "--branch", "--origin", "--upload-pack", "--config", "--jobs", "--reference", "--reference-if-able",
      "--separate-git-dir", "--depth", "--shallow-since", "--shallow-exclude", "--template", "--filter", "--bundle-uri", "--revision",
      "--server-option",
    ]),
  ],
  ["fetch", new Set(GIT_FETCH_VALUE_OPTIONS)],
  ["pull", new Set([...GIT_FETCH_VALUE_OPTIONS, "-s", "-X", "--strategy", "--strategy-option"])],
  ["push", new Set(["-o", "--push-option", "--receive-pack", "--exec", "--repo"])],
  ["ls-remote", new Set(["-o", "--upload-pack", "--sort", "--server-option"])],
]);
// Subcommands that take a repository among their positionals and no refspec.
const GIT_REPOSITORY_ANYWHERE_SUBCOMMANDS = new Set(["remote", "submodule"]);

// Finds destinations in any command: URLs with a scheme, IPv4 addresses, and proxies anywhere in the tokens, plus
// the host arguments of networking tools such as ssh, scp, and nc. extraText holds words that are not arguments,
// such as the text of a here-string: a URL in it is read, a host argument is not.
export function collectGenericDestinations(tokens: string[], commandIndex: number | null, extraText: string[] = []): GenericDestination[] {
  const destinations = new Map<string, GenericDestination>();
  const add = (rawTarget: string, host: string | null): void => {
    const key = host ?? `\0${rawTarget}`;
    if (!destinations.has(key)) destinations.set(key, { rawTarget, host });
  };

  [...tokens, ...extraText].forEach((token, tokenIndex) => {
    collectUrlDestinations(token, add);
    collectIpv4Destinations(token, add);
    collectProxyDestinations(token, tokenIndex < tokens.length ? tokens[tokenIndex + 1] : undefined, add);

    const remoteHost = USER_AT_HOST_PATH_PATTERN.exec(token)?.[1];
    if (remoteHost) addHostTarget(token, remoteHost, add);
  });
  if (commandIndex !== null) collectNetworkToolDestinations(tokens, commandIndex, add);

  return [...destinations.values()];
}

// The hosts of bash socket devices such as "/dev/tcp/host/443". Bash opens the connection itself when one is the
// target of a redirection, whatever the command is. A device among the words counts only when the text can reach
// a shell: a search pattern or a commit message that mentions one is plain text.
export function collectSocketDeviceDestinations(words: string[], redirectionTargets: string[], redirectionsOnly: boolean): GenericDestination[] {
  const destinations = new Map<string, GenericDestination>();
  const add = (rawTarget: string, host: string | null): void => {
    const key = host ?? `\0${rawTarget}`;
    if (!destinations.has(key)) destinations.set(key, { rawTarget, host });
  };

  for (const text of redirectionsOnly ? redirectionTargets : [...redirectionTargets, ...words]) {
    for (const match of text.matchAll(SOCKET_DEVICE_PATTERN)) addHostTarget(match[0], match[1] ?? "", add);
  }

  return [...destinations.values()];
}

// The scheme and host of a target when no expansion touches them, as in "https://host/$path".
// strictGlobs also refuses every brace and bracket range, which curl expands itself.
export function extractStaticHostPrefix(token: string, strictGlobs = false): string | null {
  const scheme = URL_SCHEME_PATTERN.exec(token)?.[0] ?? "";
  const authority = readHostPart(token.slice(scheme.length));
  const host = authority.includes("@") || authority.startsWith("[") ? authority : authority.replace(/:[^:]*$/u, "");
  // A variable in the port leaves the host readable. A brace list or a backslash anywhere before the path does not.
  if (host.length === 0 || SHELL_EXPANSION_PATTERN.test(host) || isAmbiguousHostPart(authority, strictGlobs)) return null;

  return `${scheme}${host}`;
}

// True when the host part of a target cannot be read as one host: it is written with a shell expansion or a
// brace list, with a backslash, or (strictGlobs) with a curl glob.
export function hasExpandingHost(token: string, strictGlobs = false): boolean {
  const scheme = URL_SCHEME_PATTERN.exec(token)?.[0] ?? "";
  const authority = readHostPart(token.slice(scheme.length));

  return authority.length > 0 && (SHELL_EXPANSION_PATTERN.test(authority) || isAmbiguousHostPart(authority, strictGlobs));
}

// The text before the path, query, or fragment. A brace group belongs to it as a whole, because bash expands
// "github.com{/x,.other.example/y}" into a second host.
function readHostPart(text: string): string {
  let depth = 0;

  for (let index = 0; index < text.length; index += 1) {
    const character = text[index] ?? "";
    if (character === "{") depth += 1;
    else if (character === "}") depth = Math.max(0, depth - 1);
    else if (depth === 0 && (character === "/" || character === "?" || character === "#")) return text.slice(0, index);
  }

  return text;
}

function isAmbiguousHostPart(authority: string, strictGlobs: boolean): boolean {
  // curl takes "good.example\@other.example" to the second host, where a URL parser reads the first.
  if (authority.includes("\\") || hasBraceExpansion(authority)) return true;
  if (!strictGlobs) return false;

  const withoutUser = authority.replace(/^.*@/u, "");

  return URL_GLOB_PATTERN.test(withoutUser) || (/[[\]]/u.test(withoutUser) && !BRACKETED_IPV6_PATTERN.test(withoutUser));
}

// Bash expands "{a,b}" and "{1..3}" into several words. One pass: a pattern would rescan a long list of commas.
function hasBraceExpansion(text: string): boolean {
  let openIndex = -1;
  let hasSeparator = false;

  for (let index = 0; index < text.length; index += 1) {
    const character = text[index] ?? "";
    if (character === "{") {
      openIndex = index;
      hasSeparator = false;
    } else if (character === "}") {
      if (openIndex !== -1 && hasSeparator) return true;
      openIndex = -1;
    } else if (/\s/u.test(character)) {
      openIndex = -1;
    } else if (openIndex !== -1 && (character === "," || (character === "." && text[index + 1] === "."))) {
      hasSeparator = true;
    }
  }

  return false;
}

type AddDestination = (rawTarget: string, host: string | null) => void;

function collectUrlDestinations(token: string, add: AddDestination): void {
  for (const match of token.matchAll(URL_PATTERN)) {
    const url = match[0];
    if (LOCAL_URL_SCHEMES.has((match[1] ?? "").toLowerCase())) continue;

    // The URL pattern stops at a comma and at a backslash, so the host part is read again up to its real end.
    const rest = token.slice(match.index);
    const textEnd = rest.search(URL_TEXT_END_PATTERN);
    if (hasExpandingHost(textEnd === -1 ? rest : rest.slice(0, textEnd))) {
      add(url, null);
      continue;
    }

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

// A proxy named in a variable, a config key, or an option carries the whole request, so it is a destination too.
function collectProxyDestinations(token: string, nextToken: string | undefined, add: AddDestination): void {
  if (PROXY_OPTION_PATTERN.test(token)) {
    if (nextToken !== undefined) addProxyHost(`${token} ${nextToken}`, nextToken, add);
    return;
  }

  const assignment = PROXY_ASSIGNMENT_PATTERN.exec(token);
  if (!assignment) return;

  const name = (assignment[1] ?? "").toLowerCase();
  if (PROXY_ENV_NAME_PATTERN.test(name) || PROXY_CONFIG_NAMES.has(name)) addProxyHost(token, assignment[2] ?? "", add);
}

// "off", "false", and a variable are not hosts: only a literal value shaped like one counts.
function addProxyHost(rawTarget: string, value: string, add: AddDestination): void {
  if (SHELL_EXPANSION_PATTERN.test(value)) return;
  if (!URL_SCHEME_PATTERN.test(value) && !/[.:]/u.test(value) && value !== "localhost") return;

  addHostTarget(rawTarget, value, add);
}

function collectNetworkToolDestinations(tokens: string[], commandIndex: number, add: AddDestination): void {
  const commandName = (tokens[commandIndex] ?? "").split("/").pop()?.toLowerCase() ?? "";
  const argumentsAfterCommand = tokens.slice(commandIndex + 1);

  if (commandName === "git") {
    collectGitRepositoryDestinations(argumentsAfterCommand, add);
    return;
  }
  if (commandName === "agent-browser") {
    collectBrowserPageDestinations(argumentsAfterCommand, add);
    return;
  }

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

  const { positionals, hostValues, configValues } = parseToolArguments(argumentsAfterCommand, rules);
  for (const hostValue of hostValues.flatMap((value) => value.split(","))) addHostArgument(hostValue, add);
  for (const configValue of configValues) addSshConfigDestinations(configValue, add);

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

function collectBrowserPageDestinations(tokens: string[], add: AddDestination): void {
  // "open example.com" and "tab new example.com" load a page: the browser adds the scheme.
  const opensAt = tokens.findIndex((token, index) => BROWSER_PAGE_SUBCOMMANDS.has(token) || (token === "new" && tokens[index - 1] === "tab"));
  if (opensAt === -1) return;

  // Options and their values can stand between the subcommand and the page.
  for (const token of tokens.slice(opensAt + 1)) {
    if (!token.startsWith("-") && !BROWSER_LOCAL_PAGE_PATTERN.test(token) && (/[.:]/u.test(token) || token === "localhost")) addHostArgument(token, add);
  }
}

// "git clone host.example:team/repo.git" names a host the same way "git@host.example:team/repo.git" does. Only the
// repository argument is read, so a refspec such as "v1.2.3:v1.2.3" after it is not a host.
function collectGitRepositoryDestinations(argumentsAfterGit: string[], add: AddDestination): void {
  let tokenIndex = 0;
  while (tokenIndex < argumentsAfterGit.length && (argumentsAfterGit[tokenIndex] ?? "").startsWith("-")) {
    tokenIndex += GIT_GLOBAL_VALUE_OPTIONS.has(argumentsAfterGit[tokenIndex] ?? "") ? 2 : 1;
  }

  const subcommand = argumentsAfterGit[tokenIndex] ?? "";
  const subcommandArguments = argumentsAfterGit.slice(tokenIndex + 1);
  if (GIT_REPOSITORY_ANYWHERE_SUBCOMMANDS.has(subcommand)) {
    for (const token of subcommandArguments) addScpStyleRemote(token, add);
    return;
  }
  if (subcommand === "archive") {
    // "git archive --remote=host:path HEAD": the positional is a tree such as "HEAD:src", never a repository.
    subcommandArguments.forEach((token, index) => {
      if (token === "--remote") addScpStyleRemote(subcommandArguments[index + 1] ?? "", add);
      if (token.startsWith("--remote=")) addScpStyleRemote(token.slice("--remote=".length), add);
    });
    return;
  }

  const valueOptions = GIT_REPOSITORY_SUBCOMMAND_VALUE_OPTIONS.get(subcommand);
  if (valueOptions) addGitRepositoryArgument(subcommandArguments, valueOptions, add);
}

function addGitRepositoryArgument(tokens: string[], valueOptions: ReadonlySet<string>, add: AddDestination): void {
  for (let tokenIndex = 0; tokenIndex < tokens.length; tokenIndex += 1) {
    const token = tokens[tokenIndex] ?? "";
    if (token === "--") {
      addScpStyleRemote(tokens[tokenIndex + 1] ?? "", add);
      return;
    }
    if (!token.startsWith("-")) {
      addScpStyleRemote(token, add);
      return;
    }

    const separatorIndex = token.indexOf("=");
    const optionName = separatorIndex === -1 ? token : token.slice(0, separatorIndex);
    const takesNextToken = separatorIndex === -1 && valueOptions.has(optionName);
    // "git push --repo=host:path" names the repository in an option.
    if (optionName === "--repo") {
      addScpStyleRemote(separatorIndex === -1 ? (tokens[tokenIndex + 1] ?? "") : token.slice(separatorIndex + 1), add);
    }
    if (takesNextToken) tokenIndex += 1;
  }
}

function addScpStyleRemote(token: string, add: AddDestination): void {
  const host = SCP_STYLE_REMOTE_PATTERN.exec(token)?.[1];
  if (host) addHostTarget(token, host, add);
}

// "-o HostName=real.example", "-o ProxyJump=jump.example", and "-o ProxyCommand=nc proxy.example 443" connect
// somewhere other than the host the command names.
function addSshConfigDestinations(configLine: string, add: AddDestination): void {
  const line = configLine.trimStart();
  const name = /^[A-Za-z]+(?=[=\s])/u.exec(line)?.[0];
  if (!name) return;

  const key = name.toLowerCase();
  const value = line.slice(name.length).trimStart().replace(/^=/u, "").trim();
  if (value.length === 0 || value.toLowerCase() === "none") return;

  if (key === "hostname") addHostArgument(value, add);
  if (key === "proxyjump") value.split(",").forEach((hop) => addHostArgument(hop.trim(), add));
  if (key === "proxycommand") {
    for (const destination of collectGenericDestinations(value.split(/\s+/u), 0)) add(destination.rawTarget, destination.host);
  }
}

function parseToolArguments(tokens: string[], rules: NetworkToolRules): ParsedToolArguments {
  const parsed: ParsedToolArguments = { positionals: [], hostValues: [], configValues: [] };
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

    tokenIndex += readShortOptionCluster(token, tokens[tokenIndex], rules, parsed);
  }

  return parsed;
}

// Reads "-vp 22" the way getopt does: the first value-taking letter ends the cluster, and its value is the
// rest of the token ("-p22") or the next token ("-p 22"). Returns how many following tokens were consumed.
function readShortOptionCluster(token: string, nextToken: string | undefined, rules: NetworkToolRules, parsed: ParsedToolArguments): number {
  const letters = token.slice(1);

  for (let index = 0; index < letters.length; index += 1) {
    const letter = letters[index] ?? "";
    const isHostValue = rules.hostValueOptions?.includes(letter) ?? false;
    if (!isHostValue && !rules.shortValueOptions.includes(letter)) continue;

    const inlineValue = letters.slice(index + 1);
    const value = inlineValue.length > 0 ? inlineValue : (nextToken ?? "");
    if (isHostValue) parsed.hostValues.push(value);
    if (rules.configOption === letter) parsed.configValues.push(value);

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
  if (SHELL_EXPANSION_PATTERN.test(target) || hasExpandingHost(target)) {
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
  if (HOSTLESS_URL_PATTERN.test(target)) return;

  // The second try drops a malformed port. The scheme is kept apart, or its colon would be taken for the port's.
  const scheme = URL_SCHEME_PATTERN.exec(target)?.[0] ?? "";
  const withoutPort = `${scheme}${target.slice(scheme.length).replace(/:[^:\]]*$/u, "")}`;
  const host = normalizeHostInput(target).host ?? normalizeHostInput(withoutPort).host;
  if (host) add(rawTarget, host);
}
