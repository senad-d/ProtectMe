import { collectGenericDestinations, extractStaticHostPrefix } from "./generic-destination-scan.ts";
import { normalizeHostInput } from "./host-normalization.ts";

export const SUPPORTED_BASH_NETWORK_CLIS = ["curl", "wget", "http", "https"] as const;

export type SupportedBashNetworkCli = (typeof SUPPORTED_BASH_NETWORK_CLIS)[number];

export interface BashNetworkRequestCandidate {
  // "command" marks a segment blocked because the program it runs cannot be determined.
  cli: SupportedBashNetworkCli | "command";
  rawTarget: string;
  host: string;
  segment: string;
  segmentIndex: number;
  tokenIndex: number;
  unsupportedReason?: string;
}

interface CliInvocation {
  cli: SupportedBashNetworkCli;
  tokenIndex: number;
}

// A wrapper that runs its arguments as a shell command string, which is parsed again as a full command.
interface ShellCommandInvocation {
  shellCommand: string;
  // False when the string was picked out of the arguments, so the other arguments stay unparsed.
  coversAllArguments: boolean;
}

// A command that is neither a supported CLI nor a known wrapper.
interface OtherCommandInvocation {
  commandIndex: number;
}

// A command that never runs its arguments as a program, so a CLI name among them is only text.
interface InertCommandRules {
  // When set, the token after the command must be one of these.
  subcommands?: ReadonlySet<string>;
  // Options that make the command run a program named in its arguments.
  blockedOptionPrefixes?: readonly string[];
  // True when the command can open network connections itself, so a URL among its arguments is a destination.
  contactsNetwork?: boolean;
}

interface SimpleWrapperRules {
  longValueOptions: ReadonlySet<string>;
  shortValueOptions: ReadonlySet<string>;
  // Positional arguments between the options and the wrapped command, such as the taskset mask.
  positionalCount: number;
}

interface LongOptionDetails {
  optionName: string;
  inlineValue: string | null;
}

interface TargetToken {
  token: string;
  tokenIndex: number;
  unsupportedReason?: string;
}

interface BashSegmentScanState {
  currentSegment: string;
  quote: BashQuote | null;
  escaped: boolean;
  skipNextCharacter: boolean;
}

interface BashTokenScanState {
  currentToken: string;
  quote: BashQuote | null;
  escaped: boolean;
}

interface OptionValueHandlingRules {
  networkValueFlags?: ReadonlySet<string>;
  plainValueFlags?: ReadonlySet<string>;
  unsupportedValueFlags?: ReadonlyMap<string, string>;
  urlValueFlags?: ReadonlySet<string>;
}

type BashQuote = "'" | '"';
type OptionValueHandling = "network" | "plain" | "unsupported" | "url";
type SimpleWrapperName = "chrt" | "doas" | "ionice" | "nohup" | "setsid" | "stdbuf" | "systemd-run" | "taskset" | "unshare";
type WrapperName = SimpleWrapperName | "command" | "env" | "exec" | "nice" | "runuser" | "sudo" | "time" | "timeout" | "watch";

const SUPPORTED_CLI_SET = new Set<string>(SUPPORTED_BASH_NETWORK_CLIS);
const HTTP_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"]);
const NO_OPTIONS: ReadonlySet<string> = new Set();
// Wrappers shaped "wrapper [options] [positionals] command args...". A wrongly skipped token leaves no
// command in command position, so the uninspected-CLI check still blocks the segment.
const SIMPLE_WRAPPER_RULES: ReadonlyMap<string, SimpleWrapperRules> = new Map<SimpleWrapperName, SimpleWrapperRules>([
  [
    "chrt",
    {
      longValueOptions: new Set(["--sched-runtime", "--sched-period", "--sched-deadline"]),
      shortValueOptions: new Set(["T", "P", "D"]),
      positionalCount: 1,
    },
  ],
  ["doas", { longValueOptions: NO_OPTIONS, shortValueOptions: new Set(["a", "C", "u"]), positionalCount: 0 }],
  [
    "ionice",
    {
      longValueOptions: new Set(["--class", "--classdata", "--pid", "--pgid", "--uid"]),
      shortValueOptions: new Set(["c", "n", "p", "P", "u"]),
      positionalCount: 0,
    },
  ],
  ["nohup", { longValueOptions: NO_OPTIONS, shortValueOptions: NO_OPTIONS, positionalCount: 0 }],
  ["setsid", { longValueOptions: NO_OPTIONS, shortValueOptions: NO_OPTIONS, positionalCount: 0 }],
  [
    "stdbuf",
    { longValueOptions: new Set(["--input", "--output", "--error"]), shortValueOptions: new Set(["i", "o", "e"]), positionalCount: 0 },
  ],
  [
    "systemd-run",
    {
      longValueOptions: new Set([
        "--description",
        "--gid",
        "--host",
        "--machine",
        "--nice",
        "--on-active",
        "--on-boot",
        "--on-calendar",
        "--on-startup",
        "--on-unit-active",
        "--on-unit-inactive",
        "--path-property",
        "--property",
        "--service-type",
        "--setenv",
        "--slice",
        "--socket-property",
        "--timer-property",
        "--uid",
        "--unit",
        "--working-directory",
      ]),
      shortValueOptions: new Set(["E", "H", "M", "p", "u"]),
      positionalCount: 0,
    },
  ],
  ["taskset", { longValueOptions: NO_OPTIONS, shortValueOptions: NO_OPTIONS, positionalCount: 1 }],
  [
    "unshare",
    {
      longValueOptions: new Set([
        "--boottime",
        "--map-group",
        "--map-groups",
        "--map-user",
        "--map-users",
        "--monotonic",
        "--propagation",
        "--root",
        "--setgid",
        "--setuid",
        "--wd",
      ]),
      shortValueOptions: new Set(["G", "R", "S", "w"]),
      positionalCount: 0,
    },
  ],
]);
const RUNUSER_LONG_VALUE_OPTIONS = new Set(["--group", "--shell", "--supp-group", "--user", "--whitelist-environment"]);
const RUNUSER_SHORT_VALUE_OPTIONS = new Set(["g", "G", "s", "u", "w"]);
const RUNUSER_COMMAND_STRING_OPTIONS = new Set(["-c", "--command", "--session-command"]);
const RUNUSER_USER_OPTIONS = new Set(["-u", "--user"]);
const WATCH_LONG_VALUE_OPTIONS = new Set(["--equexit", "--interval", "--shotsdir"]);
const WATCH_SHORT_VALUE_OPTIONS = new Set(["n", "q", "s"]);
const WRAPPER_COMMANDS = new Set<string>([
  "command",
  "env",
  "exec",
  "nice",
  "runuser",
  "sudo",
  "time",
  "timeout",
  "watch",
  ...SIMPLE_WRAPPER_RULES.keys(),
]);
const UNSUPPORTED_NETWORK_OPTION_HOST = "unsupported static network option";
const CURL_CONFIG_UNSUPPORTED_REASON = "curl config files can contain additional URLs or network options that ProtectMe cannot inspect safely.";
const WGET_CONFIG_UNSUPPORTED_REASON = "wget config files can contain additional URLs or network options that ProtectMe cannot inspect safely.";
const WGET_INPUT_FILE_UNSUPPORTED_REASON = "wget input files can contain additional URLs that ProtectMe cannot inspect safely.";
const STATIC_NETWORK_OPTION_UNSUPPORTED_REASON = "Network option value could not be statically parsed safely.";
const BARE_NUMBER_TARGET_UNSUPPORTED_REASON =
  "a bare number may be the value of an option ProtectMe does not recognize, so the real request host cannot be determined.";
const UNINSPECTED_CLI_UNSUPPORTED_REASON =
  "a supported network CLI appears inside shell syntax ProtectMe cannot parse (subshell, group, compound statement, quoted command, or unlisted wrapper). Run the request as a plain command.";
const UNINSPECTED_SEGMENT_MAX_LENGTH = 80;
const UNDETERMINED_COMMAND_NAME_UNSUPPORTED_REASON =
  "the command name comes from a shell expansion or glob pattern, so ProtectMe cannot tell which program runs. Write the command name literally.";
const SHELL_INTERPRETERS = new Set(["sh", "bash", "zsh", "dash", "ksh"]);
const SHELL_LONG_VALUE_OPTIONS = new Set(["--rcfile", "--init-file"]);
// Commands that never run their arguments or their input as a program. A supported CLI name in such a
// command is only text, unless the text can reach another program through a pipe, substitution, or file.
const PACKAGE_MANAGER_SUBCOMMANDS = new Set([
  "add",
  "del",
  "info",
  "install",
  "list",
  "reinstall",
  "remove",
  "search",
  "show",
  "uninstall",
  "upgrade",
]);
const NODE_PACKAGE_MANAGER_SUBCOMMANDS = new Set(["add", "i", "info", "install", "list", "ls", "remove", "rm", "uninstall", "view", "why"]);
const GIT_INERT_SUBCOMMANDS = new Set([
  "add",
  "blame",
  "branch",
  "checkout",
  "commit",
  "diff",
  "log",
  "mv",
  "rm",
  "show",
  "stash",
  "status",
  "switch",
  "tag",
]);
const ANY_ARGUMENTS: InertCommandRules = {};
const INERT_COMMAND_RULES: ReadonlyMap<string, InertCommandRules> = new Map<string, InertCommandRules>([
  ...["[", "[[", "basename", "cat", "cd", "cp", "dirname", "echo", "egrep", "fgrep", "file", "grep", "head", "ls"].map(
    (name): [string, InertCommandRules] => [name, ANY_ARGUMENTS],
  ),
  ...["mkdir", "mv", "nl", "printf", "rm", "stat", "tail", "tee", "test", "touch", "tr", "type", "uniq", "wc", "whereis", "which"].map(
    (name): [string, InertCommandRules] => [name, ANY_ARGUMENTS],
  ),
  ...["column", "cut", "jq"].map((name): [string, InertCommandRules] => [name, ANY_ARGUMENTS]),
  ...["apk", "apt", "apt-get", "brew", "dnf", "pip", "pip3", "yum"].map(
    (name): [string, InertCommandRules] => [name, { subcommands: PACKAGE_MANAGER_SUBCOMMANDS, contactsNetwork: true }],
  ),
  ...["npm", "pnpm", "yarn"].map((name): [string, InertCommandRules] => [name, { subcommands: NODE_PACKAGE_MANAGER_SUBCOMMANDS, contactsNetwork: true }]),
  ["command", { subcommands: new Set(["-v", "-V"]) }],
  ["git", { subcommands: GIT_INERT_SUBCOMMANDS }],
  ["go", { subcommands: new Set(["doc"]) }],
  ["man", { blockedOptionPrefixes: ["-"] }],
  ["rg", { blockedOptionPrefixes: ["--pre", "--hostname-bin"] }],
  ["sort", { blockedOptionPrefixes: ["--compress-program"] }],
]);
const SHELL_EXPANSION_TARGET_UNSUPPORTED_REASON =
  "the request host comes from a shell variable or command substitution, so ProtectMe cannot determine it. Write the host literally.";
// Reserved words that are followed by a command, so the command after them is in command position.
const SHELL_COMMAND_PREFIX_WORDS = new Set(["{", "if", "then", "elif", "else", "do", "while", "until", "!"]);
// A CLI name as its own word. "https://…", "http.sslVerify", "http-server", "libcurl", and ".curlrc" are not matches.
const UNINSPECTED_CLI_WORD_PATTERN = /(?<![\w.-])(curl|wget|https?)(?![\w.:/-])/iu;
const CURL_LONG_URL_VALUE_FLAGS =new Set(["--doh-url", "--ipfs-gateway", "--url"]);
const CURL_LONG_NETWORK_VALUE_FLAGS = new Set([
  "--connect-to",
  "--dns-servers",
  "--preproxy",
  "--proxy",
  "--resolve",
  "--socks4",
  "--socks4a",
  "--socks5",
  "--socks5-hostname",
]);
const CURL_LONG_UNSUPPORTED_VALUE_FLAGS = new Map([["--config", CURL_CONFIG_UNSUPPORTED_REASON]]);
const CURL_LONG_VALUE_FLAGS = new Set([
  "--abstract-unix-socket",
  "--alt-svc",
  "--aws-sigv4",
  "--cacert",
  "--capath",
  "--cert",
  "--cert-type",
  "--ciphers",
  "--connect-timeout",
  "--continue-at",
  "--cookie",
  "--cookie-jar",
  "--create-file-mode",
  "--crlfile",
  "--curves",
  "--data",
  "--data-ascii",
  "--data-binary",
  "--data-raw",
  "--data-urlencode",
  "--delegation",
  "--dns-interface",
  "--dns-ipv4-addr",
  "--dns-ipv6-addr",
  "--dump-header",
  "--ech",
  "--egd-file",
  "--engine",
  "--etag-compare",
  "--etag-save",
  "--expect100-timeout",
  "--form",
  "--form-string",
  "--ftp-account",
  "--ftp-alternative-to-user",
  "--ftp-method",
  "--ftp-port",
  "--ftp-ssl-ccc-mode",
  "--happy-eyeballs-timeout-ms",
  "--haproxy-clientip",
  "--header",
  "--help",
  "--hostpubmd5",
  "--hostpubsha256",
  "--hsts",
  "--interface",
  "--ip-tos",
  "--json",
  "--keepalive-cnt",
  "--keepalive-time",
  "--key",
  "--key-type",
  "--knownhosts",
  "--krb",
  "--libcurl",
  "--limit-rate",
  "--local-port",
  "--login-options",
  "--mail-auth",
  "--mail-from",
  "--mail-rcpt",
  "--max-filesize",
  "--max-redirs",
  "--max-time",
  "--netrc-file",
  "--noproxy",
  "--oauth2-bearer",
  "--output",
  "--output-dir",
  "--parallel-max",
  "--pass",
  "--pinnedpubkey",
  "--proto",
  "--proto-default",
  "--proto-redir",
  "--proxy-cacert",
  "--proxy-capath",
  "--proxy-cert",
  "--proxy-cert-type",
  "--proxy-ciphers",
  "--proxy-crlfile",
  "--proxy-header",
  "--proxy-key",
  "--proxy-key-type",
  "--proxy-pass",
  "--proxy-pinnedpubkey",
  "--proxy-service-name",
  "--proxy-tls13-ciphers",
  "--proxy-tlsauthtype",
  "--proxy-tlspassword",
  "--proxy-tlsuser",
  "--proxy-user",
  "--pubkey",
  "--quote",
  "--random-file",
  "--range",
  "--rate",
  "--referer",
  "--request",
  "--request-target",
  "--retry",
  "--retry-delay",
  "--retry-max-time",
  "--sasl-authzid",
  "--service-name",
  "--sigalgs",
  "--socks5-gssapi-service",
  "--speed-limit",
  "--speed-time",
  "--ssl-sessions",
  "--stderr",
  "--telnet-option",
  "--tftp-blksize",
  "--time-cond",
  "--tls-max",
  "--tls13-ciphers",
  "--tlsauthtype",
  "--tlspassword",
  "--tlsuser",
  "--trace",
  "--trace-ascii",
  "--trace-config",
  "--unix-socket",
  "--upload-file",
  "--upload-flags",
  "--url-query",
  "--user",
  "--user-agent",
  "--variable",
  "--vlan-priority",
  "--write-out",
]);
const WGET_LONG_NETWORK_VALUE_FLAGS = new Set(["--execute"]);
const WGET_LONG_UNSUPPORTED_VALUE_FLAGS = new Map([
  ["--config", WGET_CONFIG_UNSUPPORTED_REASON],
  ["--input-file", WGET_INPUT_FILE_UNSUPPORTED_REASON],
]);
const WGET_LONG_VALUE_FLAGS = new Set([
  "--accept",
  "--accept-regex",
  "--append-output",
  "--base",
  "--bind-address",
  "--body-data",
  "--body-file",
  "--ca-certificate",
  "--ca-directory",
  "--certificate",
  "--certificate-type",
  "--ciphers",
  "--compression",
  "--connect-timeout",
  "--crl-file",
  "--cut-dirs",
  "--default-page",
  "--directory-prefix",
  "--dns-timeout",
  "--domains",
  "--egd-file",
  "--exclude-directories",
  "--exclude-domains",
  "--ftp-password",
  "--ftp-user",
  "--header",
  "--hsts-file",
  "--http-password",
  "--http-user",
  "--include-directories",
  "--level",
  "--limit-rate",
  "--load-cookies",
  "--local-encoding",
  "--method",
  "--output-document",
  "--output-file",
  "--password",
  "--pinnedpubkey",
  "--post-data",
  "--post-file",
  "--prefer-family",
  "--private-key",
  "--private-key-type",
  "--progress",
  "--proxy-password",
  "--proxy-user",
  "--quota",
  "--random-file",
  "--read-timeout",
  "--referer",
  "--reject",
  "--reject-regex",
  "--rejected-log",
  "--remote-encoding",
  "--report-speed",
  "--restrict-file-names",
  "--retry-on-http-error",
  "--save-cookies",
  "--secure-protocol",
  "--timeout",
  "--tries",
  "--use-askpass",
  "--user",
  "--user-agent",
  "--wait",
  "--waitretry",
  "--warc-dedup",
  "--warc-file",
  "--warc-header",
  "--warc-max-size",
  "--warc-tempdir",
]);
const HTTPIE_LONG_NETWORK_VALUE_FLAGS = new Set(["--proxy"]);
const HTTPIE_LONG_VALUE_FLAGS = new Set([
  "--auth",
  "--auth-type",
  "--boundary",
  "--cert",
  "--cert-key",
  "--cert-key-pass",
  "--ciphers",
  "--default-scheme",
  "--format-options",
  "--history-print",
  "--max-headers",
  "--max-redirects",
  "--output",
  "--pretty",
  "--print",
  "--raw",
  "--response-charset",
  "--response-mime",
  "--session",
  "--session-read-only",
  "--ssl",
  "--style",
  "--timeout",
  "--verify",
]);
const CURL_SHORT_NETWORK_VALUE_FLAGS = new Set(["x"]);
const CURL_SHORT_UNSUPPORTED_VALUE_FLAGS = new Map([["K", CURL_CONFIG_UNSUPPORTED_REASON]]);
const CURL_SHORT_VALUE_FLAGS = new Set(["A", "b", "c", "C", "d", "D", "e", "E", "F", "H", "m", "o", "P", "Q", "r", "t", "T", "u", "U", "w", "X", "y", "Y", "z"]);
const WGET_SHORT_NETWORK_VALUE_FLAGS = new Set(["e"]);
const WGET_SHORT_UNSUPPORTED_VALUE_FLAGS = new Map([["i", WGET_INPUT_FILE_UNSUPPORTED_REASON]]);
const WGET_SHORT_VALUE_FLAGS = new Set(["a", "A", "B", "D", "I", "l", "o", "O", "P", "Q", "R", "t", "T", "U", "w", "X"]);
const HTTPIE_SHORT_VALUE_FLAGS = new Set(["a", "A", "o", "p", "P", "s"]);
const CURL_LONG_OPTION_VALUE_RULES: OptionValueHandlingRules = {
  networkValueFlags: CURL_LONG_NETWORK_VALUE_FLAGS,
  plainValueFlags: CURL_LONG_VALUE_FLAGS,
  unsupportedValueFlags: CURL_LONG_UNSUPPORTED_VALUE_FLAGS,
  urlValueFlags: CURL_LONG_URL_VALUE_FLAGS,
};
const WGET_LONG_OPTION_VALUE_RULES: OptionValueHandlingRules = {
  networkValueFlags: WGET_LONG_NETWORK_VALUE_FLAGS,
  plainValueFlags: WGET_LONG_VALUE_FLAGS,
  unsupportedValueFlags: WGET_LONG_UNSUPPORTED_VALUE_FLAGS,
};
const HTTPIE_LONG_OPTION_VALUE_RULES: OptionValueHandlingRules = {
  networkValueFlags: HTTPIE_LONG_NETWORK_VALUE_FLAGS,
  plainValueFlags: HTTPIE_LONG_VALUE_FLAGS,
};
const CURL_SHORT_OPTION_VALUE_RULES: OptionValueHandlingRules = {
  networkValueFlags: CURL_SHORT_NETWORK_VALUE_FLAGS,
  plainValueFlags: CURL_SHORT_VALUE_FLAGS,
  unsupportedValueFlags: CURL_SHORT_UNSUPPORTED_VALUE_FLAGS,
};
const WGET_SHORT_OPTION_VALUE_RULES: OptionValueHandlingRules = {
  networkValueFlags: WGET_SHORT_NETWORK_VALUE_FLAGS,
  plainValueFlags: WGET_SHORT_VALUE_FLAGS,
  unsupportedValueFlags: WGET_SHORT_UNSUPPORTED_VALUE_FLAGS,
};
const HTTPIE_SHORT_OPTION_VALUE_RULES: OptionValueHandlingRules = {
  plainValueFlags: HTTPIE_SHORT_VALUE_FLAGS,
};
const SUDO_LONG_VALUE_OPTIONS = new Set([
  "--chdir",
  "--close-from",
  "--command-timeout",
  "--group",
  "--host",
  "--login-class",
  "--other-user",
  "--prompt",
  "--role",
  "--type",
  "--user",
]);
const SUDO_SHORT_VALUE_OPTIONS = new Set(["C", "D", "g", "h", "p", "R", "r", "T", "t", "U", "u"]);
const ENV_LONG_VALUE_OPTIONS = new Set(["--argv0", "--chdir", "--split-string", "--unset"]);
const ENV_SHORT_VALUE_OPTIONS = new Set(["0", "C", "S", "u"]);
const TIME_LONG_VALUE_OPTIONS = new Set(["--format", "--output"]);
const TIME_SHORT_VALUE_OPTIONS = new Set(["f", "o"]);
const TIME_NO_COMMAND_OPTIONS = new Set(["--help", "--version"]);
const TIME_SHORT_NO_COMMAND_OPTIONS = new Set(["V"]);
const TIMEOUT_LONG_VALUE_OPTIONS = new Set(["--kill-after", "--signal"]);
const TIMEOUT_SHORT_VALUE_OPTIONS = new Set(["k", "s"]);
const NICE_LONG_VALUE_OPTIONS = new Set(["--adjustment"]);

export function extractBashNetworkRequestCandidates(command: string): BashNetworkRequestCandidate[] {
  return collectBashNetworkRequestCandidates(command, true);
}

// outputStaysVisible is false when the output of this command string can reach another program.
function collectBashNetworkRequestCandidates(command: string, outputStaysVisible: boolean): BashNetworkRequestCandidate[] {
  const segments = splitBashCommandSegments(command);
  const segmentTokens = segments.map(tokenizeBashSegment);
  const invocations = segmentTokens.map(findSupportedCliInvocation);
  const connected = hasUnquotedPipeOrSubstitution(command);
  const everySegmentInert = invocations.every(
    (invocation, index) => invocation !== null && "commandIndex" in invocation && isInertCommand(segmentTokens[index] ?? [], invocation.commandIndex),
  );

  return segments.flatMap((segment, segmentIndex) => {
    const tokens = segmentTokens[segmentIndex] ?? [];
    const invocation = invocations[segmentIndex] ?? null;
    const writesFile = tokens.some((token) => token.includes(">"));
    if (!invocation || "commandIndex" in invocation) {
      // Text is harmless only while nothing can read it back: no file redirect, and no pipe or substitution
      // unless every command on the line is inert.
      const textIsHarmless = outputStaysVisible && !writesFile && (!connected || everySegmentInert);
      return collectOtherCommandCandidates(segment, segmentIndex, tokens, invocation?.commandIndex ?? null, textIsHarmless);
    }

    if ("shellCommand" in invocation) {
      return collectShellCommandCandidates(segment, segmentIndex, tokens, invocation, outputStaysVisible && !writesFile && !connected);
    }

    return collectSupportedCliCandidates(segment, segmentIndex, tokens, invocation);
  });
}

function collectOtherCommandCandidates(
  segment: string,
  segmentIndex: number,
  tokens: string[],
  commandIndex: number | null,
  textIsHarmless: boolean,
): BashNetworkRequestCandidate[] {
  const uninspected = buildUninspectedCandidate(segment, segmentIndex, tokens, commandIndex, textIsHarmless);
  const candidates = uninspected ? [uninspected] : [];
  if (textIsHarmless && commandIndex !== null && isOfflineInertCommand(tokens, commandIndex)) return candidates;

  for (const { rawTarget, host } of collectGenericDestinations(tokens, commandIndex)) {
    candidates.push(buildGenericDestinationCandidate(segment, segmentIndex, rawTarget, host));
  }
  return candidates;
}

function collectShellCommandCandidates(
  segment: string,
  segmentIndex: number,
  tokens: string[],
  invocation: ShellCommandInvocation,
  outputStaysVisible: boolean,
): BashNetworkRequestCandidate[] {
  const nestedCandidates = collectBashNetworkRequestCandidates(invocation.shellCommand, outputStaysVisible);
  if (nestedCandidates.length > 0) return nestedCandidates.map((nested) => ({ ...nested, segment, segmentIndex }));

  // A command string that was read from the wrong argument must not hide a request in the other arguments.
  const otherTokens = invocation.coversAllArguments ? [] : tokens.filter((token) => token !== invocation.shellCommand);
  const uninspected = buildUninspectedCliCandidate(segment, segmentIndex, otherTokens, false);
  return uninspected ? [uninspected] : [];
}

function collectSupportedCliCandidates(
  segment: string,
  segmentIndex: number,
  tokens: string[],
  invocation: CliInvocation,
): BashNetworkRequestCandidate[] {
  const candidates: BashNetworkRequestCandidate[] = [];
  for (const target of extractTargetTokens(invocation.cli, tokens, invocation.tokenIndex + 1)) {
    if (target.unsupportedReason) {
      candidates.push(buildUnsupportedCandidate(invocation.cli, segment, segmentIndex, target));
      continue;
    }

    const host = normalizeHostInput(target.token).host;
    if (!host) continue;

    candidates.push({
      cli: invocation.cli,
      rawTarget: target.token,
      host,
      segment,
      segmentIndex,
      tokenIndex: target.tokenIndex,
    });
  }
  return candidates;
}

export function extractToolCallNetworkRequestCandidates(toolName: string, input: unknown): BashNetworkRequestCandidate[] {
  if (toolName !== "bash") return [];

  const command = extractCommandString(input);
  if (!command) return [];

  return extractBashNetworkRequestCandidates(command);
}

export function splitBashCommandSegments(command: string): string[] {
  const segments: string[] = [];
  let state = createInitialBashSegmentScanState();

  for (let index = 0; index < command.length; index += state.skipNextCharacter ? 2 : 1) {
    state = readNextBashSegmentState(command[index] ?? "", command[index + 1] ?? "", segments, state);
  }

  appendSegment(segments, state.currentSegment);

  return segments;
}

function createInitialBashSegmentScanState(): BashSegmentScanState {
  return {
    currentSegment: "",
    quote: null,
    escaped: false,
    skipNextCharacter: false,
  };
}

function readNextBashSegmentState(
  character: string,
  nextCharacter: string,
  segments: string[],
  state: BashSegmentScanState,
): BashSegmentScanState {
  if (state.escaped) return appendBashSegmentCharacter(state, character, { escaped: false });
  if (character === "\\" && state.quote !== "'") return appendBashSegmentCharacter(state, character, { escaped: true });
  if (state.quote) return appendBashSegmentCharacter(state, character, { quote: character === state.quote ? null : state.quote });
  if (isBashQuoteCharacter(character)) return appendBashSegmentCharacter(state, character, { quote: character });
  if (isSegmentSeparator(character, nextCharacter, state.currentSegment.at(-1) ?? "")) {
    return splitCurrentBashSegment(segments, state, isTwoCharacterSeparator(character, nextCharacter));
  }

  return appendBashSegmentCharacter(state, character);
}

function appendBashSegmentCharacter(
  state: BashSegmentScanState,
  character: string,
  updates: Partial<BashSegmentScanState> = {},
): BashSegmentScanState {
  return {
    currentSegment: `${state.currentSegment}${character}`,
    quote: state.quote,
    escaped: state.escaped,
    skipNextCharacter: false,
    ...updates,
  };
}

function splitCurrentBashSegment(
  segments: string[],
  state: BashSegmentScanState,
  skipNextCharacter: boolean,
): BashSegmentScanState {
  appendSegment(segments, state.currentSegment);

  return {
    currentSegment: "",
    quote: state.quote,
    escaped: false,
    skipNextCharacter,
  };
}

function isBashQuoteCharacter(character: string): character is BashQuote {
  return character === "'" || character === '"';
}

export function tokenizeBashSegment(segment: string): string[] {
  const tokens: string[] = [];
  let state = createInitialBashTokenScanState();

  for (const character of segment) state = readNextBashTokenState(character, tokens, state);

  if (state.escaped) state = appendBashTokenCharacter(state, "\\", { escaped: false });
  appendToken(tokens, state.currentToken);

  return tokens;
}

function createInitialBashTokenScanState(): BashTokenScanState {
  return {
    currentToken: "",
    quote: null,
    escaped: false,
  };
}

function readNextBashTokenState(character: string, tokens: string[], state: BashTokenScanState): BashTokenScanState {
  if (state.escaped) return appendBashTokenCharacter(state, character, { escaped: false });
  if (character === "\\" && state.quote !== "'") return { ...state, escaped: true };
  if (state.quote) return readQuotedBashTokenState(character, state);
  if (isBashQuoteCharacter(character)) return { ...state, quote: character };
  if (/\s/u.test(character)) return splitCurrentBashToken(tokens, state);

  return appendBashTokenCharacter(state, character);
}

function readQuotedBashTokenState(character: string, state: BashTokenScanState): BashTokenScanState {
  if (character === state.quote) return { ...state, quote: null };

  return appendBashTokenCharacter(state, character);
}

function appendBashTokenCharacter(
  state: BashTokenScanState,
  character: string,
  updates: Partial<BashTokenScanState> = {},
): BashTokenScanState {
  return {
    currentToken: `${state.currentToken}${character}`,
    quote: state.quote,
    escaped: state.escaped,
    ...updates,
  };
}

function splitCurrentBashToken(tokens: string[], state: BashTokenScanState): BashTokenScanState {
  appendToken(tokens, state.currentToken);

  return {
    currentToken: "",
    quote: state.quote,
    escaped: false,
  };
}

function buildUnsupportedCandidate(
  cli: SupportedBashNetworkCli,
  segment: string,
  segmentIndex: number,
  target: TargetToken,
): BashNetworkRequestCandidate {
  return {
    cli,
    rawTarget: target.token,
    host: UNSUPPORTED_NETWORK_OPTION_HOST,
    segment,
    segmentIndex,
    tokenIndex: target.tokenIndex,
    unsupportedReason: target.unsupportedReason,
  };
}

// Fail closed: a supported CLI name outside command position (subshell, group, compound statement,
// quoted command string, unlisted wrapper) may still run, and its destination cannot be read here.
function buildUninspectedCandidate(
  segment: string,
  segmentIndex: number,
  tokens: string[],
  commandIndex: number | null,
  textIsHarmless: boolean,
): BashNetworkRequestCandidate | null {
  if (commandIndex !== null) {
    const commandToken = tokens[commandIndex] ?? "";
    if (isUndeterminedCommandName(commandToken)) {
      return {
        cli: "command",
        rawTarget: truncateUninspectedSegment(commandToken),
        host: UNSUPPORTED_NETWORK_OPTION_HOST,
        segment,
        segmentIndex,
        tokenIndex: commandIndex,
        unsupportedReason: UNDETERMINED_COMMAND_NAME_UNSUPPORTED_REASON,
      };
    }
    if (textIsHarmless && isInertCommand(tokens, commandIndex)) return null;
  }

  return buildUninspectedCliCandidate(segment, segmentIndex, tokens, true);
}

// "${C}rl", "$(echo curl)", "cu{r,}l", and "/usr/bin/c*l" can all run a supported CLI under another spelling.
function isUndeterminedCommandName(token: string): boolean {
  if (token === "[" || token === "[[") return false;

  return /[`$*?[{]/u.test(token.split("/").pop() ?? token);
}

function isInertCommand(tokens: string[], commandIndex: number): boolean {
  const rules = INERT_COMMAND_RULES.get(parseCommandName(tokens[commandIndex] ?? ""));
  if (!rules) return false;
  // A backtick substitution runs before the command and is not split into its own segment.
  if (tokens.some((token) => token.includes("`"))) return false;
  if (rules.subcommands && !rules.subcommands.has(tokens[commandIndex + 1] ?? "")) return false;

  const blockedOptionPrefixes = rules.blockedOptionPrefixes ?? [];

  return !tokens.slice(commandIndex + 1).some((token) => blockedOptionPrefixes.some((prefix) => token.startsWith(prefix)));
}

// A URL passed to a command that never opens a connection, such as "echo" or "grep", is only text.
function isOfflineInertCommand(tokens: string[], commandIndex: number): boolean {
  const rules = INERT_COMMAND_RULES.get(parseCommandName(tokens[commandIndex] ?? ""));

  return rules?.contactsNetwork !== true && isInertCommand(tokens, commandIndex);
}

function buildGenericDestinationCandidate(
  segment: string,
  segmentIndex: number,
  rawTarget: string,
  host: string | null,
): BashNetworkRequestCandidate {
  const candidate = { cli: "command" as const, rawTarget, segment, segmentIndex, tokenIndex: 0 };
  if (host !== null) return { ...candidate, host };

  return { ...candidate, host: UNSUPPORTED_NETWORK_OPTION_HOST, unsupportedReason: SHELL_EXPANSION_TARGET_UNSUPPORTED_REASON };
}

function hasUnquotedPipeOrSubstitution(command: string): boolean {
  let quote: BashQuote | null = null;

  for (let index = 0; index < command.length; index += 1) {
    const character = command[index] ?? "";
    if (character === "\\" && quote !== "'") {
      index += 1;
      continue;
    }
    if (quote) {
      if (character === quote) quote = null;
      continue;
    }
    if (isBashQuoteCharacter(character)) {
      quote = character;
      continue;
    }
    if (character === "|" || character === "(" || character === ")") return true;
  }

  return false;
}

function buildUninspectedCliCandidate(
  segment: string,
  segmentIndex: number,
  tokens: string[],
  searchSegmentText: boolean,
): BashNetworkRequestCandidate | null {
  const match = (searchSegmentText ? UNINSPECTED_CLI_WORD_PATTERN.exec(segment) : null) ?? UNINSPECTED_CLI_WORD_PATTERN.exec(tokens.join(" "));
  if (!match) return null;

  return {
    cli: (match[1] ?? "").toLowerCase() as SupportedBashNetworkCli,
    rawTarget: truncateUninspectedSegment(segment),
    host: UNSUPPORTED_NETWORK_OPTION_HOST,
    segment,
    segmentIndex,
    tokenIndex: 0,
    unsupportedReason: UNINSPECTED_CLI_UNSUPPORTED_REASON,
  };
}

function truncateUninspectedSegment(segment: string): string {
  const singleLine = segment.replace(/\s+/gu, " ");

  return singleLine.length > UNINSPECTED_SEGMENT_MAX_LENGTH ? `${singleLine.slice(0, UNINSPECTED_SEGMENT_MAX_LENGTH)}…` : singleLine;
}

function extractCommandString(input: unknown): string | null {
  if (typeof input === "string") return input;
  if (!isRecord(input)) return null;

  return typeof input.command === "string" ? input.command : null;
}

function isRecord(input: unknown): input is Record<string, unknown> {
  return typeof input === "object" && input !== null;
}

function isSegmentSeparator(character: string, nextCharacter: string, previousCharacter: string): boolean {
  if (character === "&") return !isRedirectAmpersand(nextCharacter, previousCharacter);

  // Parentheses open and close subshells, command substitutions, and case patterns: each side is its own command.
  return character === ";" || character === "\n" || character === "|" || character === "(" || character === ")";
}

// "2>&1", ">&2", "<&3", and "&>file" are redirections, not the background operator.
function isRedirectAmpersand(nextCharacter: string, previousCharacter: string): boolean {
  return previousCharacter === ">" || previousCharacter === "<" || nextCharacter === ">";
}

function isTwoCharacterSeparator(character: string, nextCharacter: string): boolean {
  return (character === "&" && nextCharacter === "&") || (character === "|" && nextCharacter === "|");
}

function appendSegment(segments: string[], segment: string): void {
  const trimmedSegment = segment.trim();
  if (trimmedSegment.length > 0) segments.push(trimmedSegment);
}

function appendToken(tokens: string[], token: string): void {
  if (token.length > 0) tokens.push(token);
}

function findSupportedCliInvocation(tokens: string[]): CliInvocation | ShellCommandInvocation | OtherCommandInvocation | null {
  let tokenIndex = 0;

  while (tokenIndex < tokens.length) {
    const token = tokens[tokenIndex] ?? "";
    if (isVariableAssignment(token) || SHELL_COMMAND_PREFIX_WORDS.has(token)) {
      tokenIndex += 1;
      continue;
    }

    const cli = parseSupportedCliToken(token);
    if (cli) return { cli, tokenIndex };

    const shellCommand = readShellCommandString(tokens, tokenIndex);
    if (shellCommand !== null) return { shellCommand, coversAllArguments: parseCommandName(token) === "eval" };

    const wrapper = parseWrapperToken(token);
    if (!wrapper || isCommandLookup(tokens, tokenIndex, wrapper)) return { commandIndex: tokenIndex };
    const wrapperCommand = readWrapperShellCommandInvocation(tokens, tokenIndex, wrapper);
    if (wrapperCommand) return wrapperCommand;

    const nextTokenIndex = skipWrapperInvocation(tokens, tokenIndex, wrapper);
    if (nextTokenIndex <= tokenIndex) return null;
    tokenIndex = nextTokenIndex;
  }

  return null;
}

function readWrapperShellCommandInvocation(tokens: string[], wrapperIndex: number, wrapper: WrapperName): ShellCommandInvocation | null {
  if (wrapper === "watch") return buildWatchShellCommandInvocation(tokens, wrapperIndex);
  if (wrapper !== "runuser") return null;

  const shellCommand = readRunuserCommandString(tokens, wrapperIndex);
  return shellCommand === null ? null : { shellCommand, coversAllArguments: false };
}

// "command -v name" and "command -V name" only look a command up.
function isCommandLookup(tokens: string[], wrapperIndex: number, wrapper: WrapperName): boolean {
  const nextToken = tokens[wrapperIndex + 1] ?? "";

  return wrapper === "command" && (nextToken === "-v" || nextToken === "-V");
}

// "eval words..." and "sh -c 'string'" run a shell command string.
function readShellCommandString(tokens: string[], commandIndex: number): string | null {
  const commandName = parseCommandName(tokens[commandIndex] ?? "");
  if (commandName === "eval") return tokens.slice(commandIndex + 1).join(" ");
  if (!SHELL_INTERPRETERS.has(commandName)) return null;

  let readsCommandString = false;
  let tokenIndex = commandIndex + 1;

  while (tokenIndex < tokens.length) {
    const token = tokens[tokenIndex] ?? "";
    if (token === "--") {
      tokenIndex += 1;
      break;
    }
    if (!/^[-+]./u.test(token)) break;

    const isShortCluster = !token.startsWith("--");
    if (isShortCluster && token.startsWith("-") && token.includes("c")) readsCommandString = true;

    // "-o name", "-O name", and clusters ending in them take the next token as their value.
    const takesValue = isShortCluster ? /[oO]$/u.test(token) : SHELL_LONG_VALUE_OPTIONS.has(token);
    tokenIndex += takesValue ? 2 : 1;
  }

  return readsCommandString ? (tokens[tokenIndex] ?? "") : null;
}

function isVariableAssignment(token: string): boolean {
  return /^[A-Za-z_]\w*=/u.test(token);
}

function parseSupportedCliToken(token: string): SupportedBashNetworkCli | null {
  const commandName = parseCommandName(token);

  return SUPPORTED_CLI_SET.has(commandName) ? (commandName as SupportedBashNetworkCli) : null;
}

function parseWrapperToken(token: string): WrapperName | null {
  const commandName = parseCommandName(token);

  return WRAPPER_COMMANDS.has(commandName) ? (commandName as WrapperName) : null;
}

function parseCommandName(token: string): string {
  return token.split("/").pop()?.toLowerCase() ?? token.toLowerCase();
}

function skipWrapperInvocation(tokens: string[], wrapperIndex: number, wrapper: WrapperName): number {
  const simpleRules = SIMPLE_WRAPPER_RULES.get(wrapper);
  if (simpleRules) return skipSimpleWrapper(tokens, wrapperIndex, simpleRules);
  if (wrapper === "runuser") return skipRunuserWrapper(tokens, wrapperIndex);
  if (wrapper === "command") return skipCommandWrapper(tokens, wrapperIndex);
  if (wrapper === "env") return skipEnvWrapper(tokens, wrapperIndex);
  if (wrapper === "exec") return skipExecWrapper(tokens, wrapperIndex);
  if (wrapper === "nice") return skipNiceWrapper(tokens, wrapperIndex);
  if (wrapper === "sudo") return skipSudoWrapper(tokens, wrapperIndex);
  if (wrapper === "time") return skipTimeWrapper(tokens, wrapperIndex);

  return skipTimeoutWrapper(tokens, wrapperIndex);
}

function skipWrapperOptions(
  tokens: string[],
  wrapperIndex: number,
  longValueOptions: ReadonlySet<string>,
  shortValueOptions: ReadonlySet<string>,
): number {
  let tokenIndex = wrapperIndex + 1;

  while (tokenIndex < tokens.length) {
    const token = tokens[tokenIndex] ?? "";
    if (token === "--") return tokenIndex + 1;

    const nextTokenIndex = skipWrapperOptionToken(token, tokenIndex, longValueOptions, shortValueOptions);
    if (nextTokenIndex === null) return tokenIndex;

    tokenIndex = nextTokenIndex;
  }

  return tokenIndex;
}

function skipSimpleWrapper(tokens: string[], wrapperIndex: number, rules: SimpleWrapperRules): number {
  const commandIndex = skipWrapperOptions(tokens, wrapperIndex, rules.longValueOptions, rules.shortValueOptions) + rules.positionalCount;

  return Math.min(commandIndex, tokens.length);
}

// watch joins its arguments with spaces and runs the result through "sh -c".
function buildWatchShellCommandInvocation(tokens: string[], wrapperIndex: number): ShellCommandInvocation {
  const commandIndex = skipWrapperOptions(tokens, wrapperIndex, WATCH_LONG_VALUE_OPTIONS, WATCH_SHORT_VALUE_OPTIONS);

  return { shellCommand: tokens.slice(commandIndex).join(" "), coversAllArguments: true };
}

// "runuser [user] -c 'command'" runs a shell command string. After "-u user" the first positional is the
// command itself, so a later "-c" belongs to that command and is not read here.
function readRunuserCommandString(tokens: string[], wrapperIndex: number): string | null {
  let namesUser = false;
  let tokenIndex = wrapperIndex + 1;

  while (tokenIndex < tokens.length) {
    const token = tokens[tokenIndex] ?? "";
    const details = parseLongOptionDetails(token);
    if (token === "--") return null;
    if (RUNUSER_COMMAND_STRING_OPTIONS.has(token)) return tokens[tokenIndex + 1] ?? "";
    if (RUNUSER_COMMAND_STRING_OPTIONS.has(details.optionName) && details.inlineValue !== null) return details.inlineValue;
    if (isRunuserUserOption(token)) namesUser = true;

    const nextTokenIndex = skipWrapperOptionToken(token, tokenIndex, RUNUSER_LONG_VALUE_OPTIONS, RUNUSER_SHORT_VALUE_OPTIONS);
    if (nextTokenIndex === null && namesUser) return null;

    tokenIndex = nextTokenIndex ?? tokenIndex + 1;
  }

  return null;
}

function isRunuserUserOption(token: string): boolean {
  return RUNUSER_USER_OPTIONS.has(parseLongOptionDetails(token).optionName) || /^-[^-]*u/u.test(token);
}

// Only "runuser -u user [--] command" names a command directly. Without -u the first positional is the user.
function skipRunuserWrapper(tokens: string[], wrapperIndex: number): number {
  const commandIndex = skipWrapperOptions(tokens, wrapperIndex, RUNUSER_LONG_VALUE_OPTIONS, RUNUSER_SHORT_VALUE_OPTIONS);
  const options = tokens.slice(wrapperIndex + 1, commandIndex);
  const namesUser = options.some(isRunuserUserOption);

  return namesUser ? commandIndex : wrapperIndex;
}

function skipCommandWrapper(tokens: string[], wrapperIndex: number): number {
  let tokenIndex = wrapperIndex + 1;

  while (tokenIndex < tokens.length) {
    const token = tokens[tokenIndex] ?? "";
    if (token === "--") return tokenIndex + 1;
    if (token === "-p") {
      tokenIndex += 1;
      continue;
    }
    if (token === "-v" || token === "-V") return tokens.length;

    return tokenIndex;
  }

  return tokenIndex;
}

function skipExecWrapper(tokens: string[], wrapperIndex: number): number {
  let tokenIndex = wrapperIndex + 1;

  while (tokenIndex < tokens.length) {
    const token = tokens[tokenIndex] ?? "";
    if (token === "--") return tokenIndex + 1;
    if (token === "-a") return tokenIndex + 2;
    if (token === "-c" || token === "-l") {
      tokenIndex += 1;
      continue;
    }

    return tokenIndex;
  }

  return tokenIndex;
}

function skipSudoWrapper(tokens: string[], wrapperIndex: number): number {
  let tokenIndex = wrapperIndex + 1;

  while (tokenIndex < tokens.length) {
    const token = tokens[tokenIndex] ?? "";
    if (token === "--") return tokenIndex + 1;

    const nextTokenIndex = skipWrapperOptionToken(token, tokenIndex, SUDO_LONG_VALUE_OPTIONS, SUDO_SHORT_VALUE_OPTIONS);
    if (nextTokenIndex === null) return tokenIndex;

    tokenIndex = nextTokenIndex;
  }

  return tokenIndex;
}

function skipEnvWrapper(tokens: string[], wrapperIndex: number): number {
  let tokenIndex = wrapperIndex + 1;

  while (tokenIndex < tokens.length) {
    const token = tokens[tokenIndex] ?? "";
    if (token === "--") {
      tokenIndex += 1;
      continue;
    }
    if (isVariableAssignment(token)) {
      tokenIndex += 1;
      continue;
    }

    const nextTokenIndex = skipWrapperOptionToken(token, tokenIndex, ENV_LONG_VALUE_OPTIONS, ENV_SHORT_VALUE_OPTIONS);
    if (nextTokenIndex === null) return tokenIndex;

    tokenIndex = nextTokenIndex;
  }

  return tokenIndex;
}

function skipTimeWrapper(tokens: string[], wrapperIndex: number): number {
  let tokenIndex = wrapperIndex + 1;

  while (tokenIndex < tokens.length) {
    const token = tokens[tokenIndex] ?? "";
    if (token === "--") return tokenIndex + 1;
    if (TIME_NO_COMMAND_OPTIONS.has(token)) return tokens.length;
    if (hasShortWrapperNoCommandOption(token, TIME_SHORT_NO_COMMAND_OPTIONS)) return tokens.length;

    const nextTokenIndex = skipWrapperOptionToken(token, tokenIndex, TIME_LONG_VALUE_OPTIONS, TIME_SHORT_VALUE_OPTIONS);
    if (nextTokenIndex === null) return tokenIndex;

    tokenIndex = nextTokenIndex;
  }

  return tokenIndex;
}

function skipTimeoutWrapper(tokens: string[], wrapperIndex: number): number {
  let tokenIndex = wrapperIndex + 1;

  while (tokenIndex < tokens.length) {
    const token = tokens[tokenIndex] ?? "";
    if (token === "--") {
      tokenIndex += 1;
      break;
    }

    const nextTokenIndex = skipWrapperOptionToken(token, tokenIndex, TIMEOUT_LONG_VALUE_OPTIONS, TIMEOUT_SHORT_VALUE_OPTIONS);
    if (nextTokenIndex === null) break;

    tokenIndex = nextTokenIndex;
  }

  return tokenIndex < tokens.length ? tokenIndex + 1 : tokenIndex;
}

function skipNiceWrapper(tokens: string[], wrapperIndex: number): number {
  let tokenIndex = wrapperIndex + 1;

  while (tokenIndex < tokens.length) {
    const token = tokens[tokenIndex] ?? "";
    if (token === "--") return tokenIndex + 1;
    if (isNiceAdjustmentToken(token)) {
      tokenIndex += 1;
      continue;
    }
    if (!token.startsWith("-") || token === "-") return tokenIndex;
    if (token.startsWith("--")) {
      tokenIndex = skipLongWrapperOption(token, tokenIndex, NICE_LONG_VALUE_OPTIONS);
      continue;
    }
    if (token === "-n") return tokenIndex + 2;

    return tokenIndex;
  }

  return tokenIndex;
}

function skipWrapperOptionToken(
  token: string,
  tokenIndex: number,
  longValueOptions: ReadonlySet<string>,
  shortValueOptions: ReadonlySet<string>,
): number | null {
  if (!token.startsWith("-") || token === "-") return null;
  if (token.startsWith("--")) return skipLongWrapperOption(token, tokenIndex, longValueOptions);

  return skipShortWrapperOption(token, tokenIndex, shortValueOptions);
}

function skipLongWrapperOption(token: string, tokenIndex: number, valueOptions: ReadonlySet<string>): number {
  const details = parseLongOptionDetails(token);
  if (valueOptions.has(details.optionName) && details.inlineValue === null) return tokenIndex + 2;

  return tokenIndex + 1;
}

function skipShortWrapperOption(token: string, tokenIndex: number, valueOptions: ReadonlySet<string>): number {
  const optionLetters = token.slice(1);

  for (let index = 0; index < optionLetters.length; index += 1) {
    const optionName = optionLetters[index] ?? "";
    const inlineValue = optionLetters.slice(index + 1);

    if (!valueOptions.has(optionName)) continue;

    return inlineValue.length > 0 ? tokenIndex + 1 : tokenIndex + 2;
  }

  return tokenIndex + 1;
}

function hasShortWrapperNoCommandOption(token: string, noCommandOptions: ReadonlySet<string>): boolean {
  if (!isShortOptionToken(token)) return false;

  const optionLetters = token.slice(1);

  for (const optionName of optionLetters) {
    if (noCommandOptions.has(optionName)) return true;
  }

  return false;
}

function isNiceAdjustmentToken(token: string): boolean {
  return /^-\d+$/u.test(token) || /^\+\d+$/u.test(token);
}

function extractTargetTokens(cli: SupportedBashNetworkCli, tokens: string[], startIndex: number): TargetToken[] {
  const targets: TargetToken[] = [];
  let optionParsing = true;
  let tokenIndex = startIndex;

  while (tokenIndex < tokens.length) {
    const token = tokens[tokenIndex] ?? "";

    if (optionParsing && token === "--") {
      optionParsing = false;
      tokenIndex += 1;
      continue;
    }

    if (optionParsing && token.startsWith("--")) {
      tokenIndex += calculateTokenStep(tokenIndex, handleLongOption(cli, tokens, tokenIndex, targets));
      continue;
    }

    if (optionParsing && isShortOptionToken(token)) {
      tokenIndex += calculateTokenStep(tokenIndex, handleShortOption(cli, tokens, tokenIndex, targets));
      continue;
    }

    if (isHttpieMethodToken(cli, token)) {
      tokenIndex += 1;
      continue;
    }

    appendRequestTarget(targets, token, tokenIndex);
    tokenIndex += 1;
  }

  return targets;
}

function isHttpieMethodToken(cli: SupportedBashNetworkCli, token: string): boolean {
  return (cli === "http" || cli === "https") && HTTP_METHODS.has(token.toUpperCase());
}

function calculateTokenStep(currentTokenIndex: number, handledTokenIndex: number): number {
  return Math.max(1, handledTokenIndex - currentTokenIndex + 1);
}

function handleLongOption(
  cli: SupportedBashNetworkCli,
  tokens: string[],
  tokenIndex: number,
  targets: TargetToken[],
): number {
  const token = tokens[tokenIndex] ?? "";
  const details = parseLongOptionDetails(token);
  const handling = readLongOptionValueHandling(cli, details.optionName);

  if (handling === "url") return handleOptionUrlValue(tokens, tokenIndex, targets, details.inlineValue);
  if (handling === "network") return handleOptionNetworkValue(cli, details.optionName, tokens, tokenIndex, targets, details.inlineValue);
  if (handling === "unsupported") return handleUnsupportedOptionValue(cli, details.optionName, tokens, tokenIndex, targets, details.inlineValue);
  if (handling === "plain") return details.inlineValue === null ? tokenIndex + 1 : tokenIndex;

  return tokenIndex;
}

function parseLongOptionDetails(token: string): LongOptionDetails {
  const separatorIndex = token.indexOf("=");

  return {
    optionName: separatorIndex === -1 ? token : token.slice(0, separatorIndex),
    inlineValue: separatorIndex === -1 ? null : token.slice(separatorIndex + 1),
  };
}

function readLongOptionValueHandling(cli: SupportedBashNetworkCli, optionName: string): OptionValueHandling | null {
  if (cli === "curl") return readOptionValueHandling(optionName, CURL_LONG_OPTION_VALUE_RULES);
  if (cli === "wget") return readOptionValueHandling(optionName, WGET_LONG_OPTION_VALUE_RULES);

  return readOptionValueHandling(optionName, HTTPIE_LONG_OPTION_VALUE_RULES);
}

function readOptionValueHandling(optionName: string, rules: OptionValueHandlingRules): OptionValueHandling | null {
  if (rules.urlValueFlags?.has(optionName)) return "url";
  if (rules.networkValueFlags?.has(optionName)) return "network";
  if (rules.unsupportedValueFlags?.has(optionName)) return "unsupported";
  if (rules.plainValueFlags?.has(optionName)) return "plain";

  return null;
}

function handleShortOption(
  cli: SupportedBashNetworkCli,
  tokens: string[],
  tokenIndex: number,
  targets: TargetToken[],
): number {
  const token = tokens[tokenIndex] ?? "";
  const optionLetters = token.slice(1);

  for (let index = 0; index < optionLetters.length; index += 1) {
    const optionName = optionLetters[index] ?? "";
    const inlineValue = optionLetters.slice(index + 1);
    const handling = readShortOptionValueHandling(cli, optionName);

    if (handling === "url") return handleOptionUrlValue(tokens, tokenIndex, targets, inlineValue || null);
    if (handling === "network") return handleOptionNetworkValue(cli, optionName, tokens, tokenIndex, targets, inlineValue || null);
    if (handling === "unsupported") return handleUnsupportedOptionValue(cli, optionName, tokens, tokenIndex, targets, inlineValue || null);
    if (handling === "plain") return inlineValue.length > 0 ? tokenIndex : tokenIndex + 1;
  }

  return tokenIndex;
}

function readShortOptionValueHandling(cli: SupportedBashNetworkCli, optionName: string): OptionValueHandling | null {
  if (cli === "curl") return readOptionValueHandling(optionName, CURL_SHORT_OPTION_VALUE_RULES);
  if (cli === "wget") return readOptionValueHandling(optionName, WGET_SHORT_OPTION_VALUE_RULES);

  return readOptionValueHandling(optionName, HTTPIE_SHORT_OPTION_VALUE_RULES);
}

function handleOptionUrlValue(
  tokens: string[],
  tokenIndex: number,
  targets: TargetToken[],
  inlineValue: string | null,
): number {
  if (inlineValue !== null) {
    appendRequestTarget(targets, inlineValue, tokenIndex);
    return tokenIndex;
  }

  const nextToken = tokens[tokenIndex + 1];
  if (nextToken) appendRequestTarget(targets, nextToken, tokenIndex + 1);

  return tokenIndex + 1;
}

function handleOptionNetworkValue(
  cli: SupportedBashNetworkCli,
  optionName: string,
  tokens: string[],
  tokenIndex: number,
  targets: TargetToken[],
  inlineValue: string | null,
): number {
  const value = inlineValue ?? tokens[tokenIndex + 1];
  const valueTokenIndex = inlineValue === null ? tokenIndex + 1 : tokenIndex;
  if (!value) return inlineValue === null ? tokenIndex + 1 : tokenIndex;

  const appended = appendNetworkOptionValueTargets(cli, optionName, value, valueTokenIndex, targets);
  if (!appended && shouldUnsupportedNetworkOptionFailClosed(cli, optionName, value)) {
    appendUnsupportedTarget(targets, buildOptionTargetLabel(optionName, value, inlineValue !== null), tokenIndex, STATIC_NETWORK_OPTION_UNSUPPORTED_REASON);
  }

  return inlineValue === null ? tokenIndex + 1 : tokenIndex;
}

function handleUnsupportedOptionValue(
  cli: SupportedBashNetworkCli,
  optionName: string,
  tokens: string[],
  tokenIndex: number,
  targets: TargetToken[],
  inlineValue: string | null,
): number {
  const value = inlineValue ?? tokens[tokenIndex + 1];
  const reason = readUnsupportedOptionReason(cli, optionName) ?? STATIC_NETWORK_OPTION_UNSUPPORTED_REASON;

  appendUnsupportedTarget(targets, buildOptionTargetLabel(optionName, value, inlineValue !== null), tokenIndex, reason);

  return inlineValue === null ? tokenIndex + 1 : tokenIndex;
}

function readUnsupportedOptionReason(cli: SupportedBashNetworkCli, optionName: string): string | null {
  if (cli === "curl") return CURL_LONG_UNSUPPORTED_VALUE_FLAGS.get(optionName) ?? CURL_SHORT_UNSUPPORTED_VALUE_FLAGS.get(optionName) ?? null;
  if (cli === "wget") return WGET_LONG_UNSUPPORTED_VALUE_FLAGS.get(optionName) ?? WGET_SHORT_UNSUPPORTED_VALUE_FLAGS.get(optionName) ?? null;

  return null;
}

function buildOptionTargetLabel(optionName: string, value: string | undefined, inline: boolean): string {
  if (value === undefined) return optionName;
  if (inline && optionName.startsWith("--")) return `${optionName}=${value}`;
  if (inline) return `-${optionName}${value}`;

  return `${optionName} ${value}`;
}

function appendNetworkOptionValueTargets(
  cli: SupportedBashNetworkCli,
  optionName: string,
  value: string,
  tokenIndex: number,
  targets: TargetToken[],
): boolean {
  const initialTargetCount = targets.length;

  if (cli === "curl") appendCurlNetworkOptionValueTargets(optionName, value, tokenIndex, targets);
  if (cli === "wget") appendWgetNetworkOptionValueTargets(optionName, value, tokenIndex, targets);
  if (cli === "http" || cli === "https") appendHttpieNetworkOptionValueTargets(optionName, value, tokenIndex, targets);

  return targets.length > initialTargetCount;
}

function appendCurlNetworkOptionValueTargets(optionName: string, value: string, tokenIndex: number, targets: TargetToken[]): void {
  if (optionName === "--resolve") {
    appendCurlResolveTargets(value, tokenIndex, targets);
    return;
  }
  if (optionName === "--connect-to") {
    appendCurlConnectToTargets(value, tokenIndex, targets);
    return;
  }
  if (optionName === "--dns-servers") {
    appendCommaSeparatedUrlLikeTargets(value, tokenIndex, targets);
    return;
  }

  appendUrlLikeTarget(targets, value, tokenIndex);
}

function appendWgetNetworkOptionValueTargets(optionName: string, value: string, tokenIndex: number, targets: TargetToken[]): void {
  if (optionName === "--execute" || optionName === "e") appendWgetExecuteTargets(value, tokenIndex, targets);
}

function appendHttpieNetworkOptionValueTargets(optionName: string, value: string, tokenIndex: number, targets: TargetToken[]): void {
  if (optionName === "--proxy") appendHttpieProxyTargets(value, tokenIndex, targets);
}

function appendCurlResolveTargets(value: string, tokenIndex: number, targets: TargetToken[]): void {
  const fields = splitUnbracketedColonFields(value.replace(/^\+/u, ""));
  if (fields.length < 3) {
    appendUnsupportedTarget(targets, `--resolve ${value}`, tokenIndex, STATIC_NETWORK_OPTION_UNSUPPORTED_REASON);
    return;
  }

  appendUrlLikeTarget(targets, fields[0] ?? "", tokenIndex);
  appendCommaSeparatedUrlLikeTargets(fields.slice(2).join(":"), tokenIndex, targets);
}

function appendCurlConnectToTargets(value: string, tokenIndex: number, targets: TargetToken[]): void {
  const fields = splitUnbracketedColonFields(value);
  if (fields.length < 4) {
    appendUnsupportedTarget(targets, `--connect-to ${value}`, tokenIndex, STATIC_NETWORK_OPTION_UNSUPPORTED_REASON);
    return;
  }

  appendUrlLikeTarget(targets, fields[0] ?? "", tokenIndex);
  appendUrlLikeTarget(targets, fields[2] ?? "", tokenIndex);
}

function appendWgetExecuteTargets(value: string, tokenIndex: number, targets: TargetToken[]): void {
  const initialTargetCount = targets.length;
  const assignmentValue = readAssignmentValue(value);

  appendUrlLikeTarget(targets, value, tokenIndex);
  if (assignmentValue) appendUrlLikeTarget(targets, assignmentValue, tokenIndex);
  if (targets.length === initialTargetCount && isWgetProxyDirective(value)) {
    appendUnsupportedTarget(targets, `-e ${value}`, tokenIndex, STATIC_NETWORK_OPTION_UNSUPPORTED_REASON);
  }
}

function appendHttpieProxyTargets(value: string, tokenIndex: number, targets: TargetToken[]): void {
  appendUrlLikeTarget(targets, value, tokenIndex);

  const separatorIndex = value.indexOf(":");
  if (separatorIndex === -1) return;

  appendUrlLikeTarget(targets, value.slice(separatorIndex + 1), tokenIndex);
}

function appendCommaSeparatedUrlLikeTargets(value: string, tokenIndex: number, targets: TargetToken[]): void {
  for (const part of value.split(",")) appendUrlLikeTarget(targets, trimBrackets(part.trim()), tokenIndex);
}

function appendUnsupportedTarget(targets: TargetToken[], token: string, tokenIndex: number, unsupportedReason: string): void {
  targets.push({ token, tokenIndex, unsupportedReason });
}

function shouldUnsupportedNetworkOptionFailClosed(cli: SupportedBashNetworkCli, optionName: string, value: string): boolean {
  if (cli === "wget" && (optionName === "--execute" || optionName === "e")) return isWgetProxyDirective(value);

  return true;
}

function isWgetProxyDirective(value: string): boolean {
  return /(?:^|[_.-])proxy(?:[_.-]|=|$)/iu.test(value);
}

function readAssignmentValue(value: string): string | null {
  const separatorIndex = value.indexOf("=");
  if (separatorIndex === -1) return null;

  return value.slice(separatorIndex + 1);
}

function splitUnbracketedColonFields(value: string): string[] {
  const fields: string[] = [];
  let currentField = "";
  let bracketDepth = 0;

  for (const character of value) {
    if (character === "[") bracketDepth += 1;
    if (character === "]" && bracketDepth > 0) bracketDepth -= 1;

    if (character === ":" && bracketDepth === 0) {
      fields.push(trimBrackets(currentField));
      currentField = "";
      continue;
    }

    currentField += character;
  }

  fields.push(trimBrackets(currentField));

  return fields;
}

function trimBrackets(value: string): string {
  const trimmedValue = value.trim();
  if (trimmedValue.startsWith("[") && trimmedValue.endsWith("]")) return trimmedValue.slice(1, -1);

  return trimmedValue;
}

function isShortOptionToken(token: string): boolean {
  return /^-[^-\s].*/u.test(token);
}

function appendUrlLikeTarget(targets: TargetToken[], token: string, tokenIndex: number): void {
  if (!isUrlLikeRequestTargetToken(token)) return;

  targets.push({ token, tokenIndex });
}

function appendRequestTarget(targets: TargetToken[], token: string, tokenIndex: number): void {
  if (isBareNumberHostToken(token)) {
    appendUnsupportedTarget(targets, token, tokenIndex, BARE_NUMBER_TARGET_UNSUPPORTED_REASON);
    return;
  }

  if (/[`$]/u.test(token)) {
    appendShellExpansionTarget(targets, token, tokenIndex);
    return;
  }

  appendUrlLikeTarget(targets, token, tokenIndex);
}

// A target with a shell expansion is only usable when the expansion sits after the host, as in "https://host/$path".
function appendShellExpansionTarget(targets: TargetToken[], token: string, tokenIndex: number): void {
  const trimmedToken = token.trim();
  if (trimmedToken.startsWith("-") || trimmedToken.startsWith("@") || hasAssignmentPrefix(trimmedToken)) return;

  const staticPrefix = extractStaticHostPrefix(trimmedToken);
  if (staticPrefix === null) {
    appendUnsupportedTarget(targets, token, tokenIndex, SHELL_EXPANSION_TARGET_UNSUPPORTED_REASON);
    return;
  }

  appendUrlLikeTarget(targets, staticPrefix, tokenIndex);
}

function isBareNumberHostToken(token: string): boolean {
  const trimmedToken = token.trim();
  if (/[.:]/u.test(trimmedToken) || hasUrlScheme(trimmedToken)) return false;

  return normalizeHostInput(trimmedToken).kind === "ip";
}

function isUrlLikeRequestTargetToken(token: string): boolean {
  const trimmedToken = token.trim();
  if (trimmedToken.length === 0) return false;
  if (trimmedToken.startsWith("-") || trimmedToken.startsWith("@")) return false;
  if (/[`$]/u.test(trimmedToken)) return false;
  if (hasAssignmentPrefix(trimmedToken)) return false;
  if (hasUrlScheme(trimmedToken)) return normalizeHostInput(trimmedToken).host !== null;
  if (isBareNumberHostToken(trimmedToken)) return false;

  const normalizedHost = normalizeHostInput(trimmedToken);
  if (!normalizedHost.host || !normalizedHost.kind) return false;
  if (normalizedHost.kind === "ip" || normalizedHost.kind === "localhost") return true;

  return normalizedHost.host.includes(".");
}

function hasAssignmentPrefix(token: string): boolean {
  return /^[^/?#=]+=.+/u.test(token);
}

function hasUrlScheme(token: string): boolean {
  return /^[a-z][a-z0-9+.-]*:\/\//iu.test(token);
}
