import { parseBashSegmentWords, type BashNetworkRequestCandidate } from "./bash-url-extractor.ts";

// The options a fetch may carry. An option that is not listed here can send a body, a file, a cookie, a
// credential, or the content of a variable, so a request with one is not read-only.
interface ReadOnlyOptionRules {
  // Single letters that take no value.
  flagLetters: string;
  // Single letters whose value is the rest of the cluster or the next token.
  valueLetters: string;
  // wget's two-letter options that start with "n", such as "-nv".
  prefixedFlags: ReadonlySet<string>;
  longFlags: ReadonlySet<string>;
  longValueOptions: ReadonlySet<string>;
  // Options whose value names a local file to write. A shell variable in it sends nothing.
  localFileOptions: ReadonlySet<string>;
}

const NO_PREFIXED_FLAGS: ReadonlySet<string> = new Set();
const HEADER_OPTIONS = new Set(["-H", "--header"]);
const CURL_READ_ONLY_RULES: ReadOnlyOptionRules = {
  flagLetters: "sSLfiIvk#N46OJgZRq",
  valueLetters: "omwAryYzCDeH",
  prefixedFlags: NO_PREFIXED_FLAGS,
  longFlags: new Set([
    "--silent", "--show-error", "--location", "--fail", "--fail-with-body", "--fail-early", "--include", "--head", "--verbose", "--insecure",
    "--compressed", "--progress-bar", "--no-progress-meter", "--no-buffer", "--ipv4", "--ipv6", "--remote-name", "--remote-name-all",
    "--remote-header-name", "--remote-time", "--create-dirs", "--no-clobber", "--globoff", "--http1.0", "--http1.1", "--http2",
    "--http2-prior-knowledge", "--http3", "--tlsv1.2", "--tlsv1.3", "--parallel", "--retry-all-errors", "--retry-connrefused", "--path-as-is",
    "--tcp-nodelay", "--no-keepalive", "--raw", "--disable",
  ]),
  longValueOptions: new Set([
    "--output", "--output-dir", "--max-time", "--connect-timeout", "--retry", "--retry-delay", "--retry-max-time", "--max-redirs",
    "--max-filesize", "--write-out", "--user-agent", "--range", "--limit-rate", "--rate", "--speed-time", "--speed-limit", "--time-cond",
    "--proto", "--proto-default", "--proto-redir", "--tls-max", "--continue-at", "--dump-header", "--stderr", "--referer", "--header", "--url",
    "--parallel-max",
  ]),
  localFileOptions: new Set(["-o", "--output", "--output-dir", "-D", "--dump-header", "--stderr"]),
};
const WGET_READ_ONLY_RULES: ReadOnlyOptionRules = {
  flagLetters: "qvcNS46",
  valueLetters: "OoaPtTwUQ",
  prefixedFlags: new Set(["nv", "nc", "nd", "nH", "np"]),
  longFlags: new Set([
    "--quiet", "--verbose", "--no-verbose", "--continue", "--timestamping", "--server-response", "--spider", "--inet4-only", "--inet6-only",
    "--no-check-certificate", "--no-clobber", "--content-disposition", "--trust-server-names", "--no-cache", "--no-cookies", "--no-hsts",
    "--show-progress", "--no-dns-cache", "--retry-connrefused", "--https-only", "--content-on-error",
  ]),
  longValueOptions: new Set([
    "--output-document", "--output-file", "--append-output", "--directory-prefix", "--tries", "--timeout", "--connect-timeout",
    "--read-timeout", "--dns-timeout", "--wait", "--waitretry", "--user-agent", "--header", "--max-redirect", "--limit-rate", "--quota",
    "--referer", "--progress", "--restrict-file-names", "--prefer-family", "--secure-protocol", "--compression", "--report-speed",
  ]),
  localFileOptions: new Set(["-O", "--output-document", "-o", "--output-file", "-a", "--append-output", "-P", "--directory-prefix"]),
};

/**
 * True when a curl or wget request only fetches a URL that is written out in full. A session may allow such
 * reads from unlisted hosts (session reads); any other request keeps the per-host prompt. The check is an
 * allow list: every option must be a known harmless one, and neither the URL nor a sent value may hold a shell
 * expansion, which could carry a secret. Anything unsure is not read-only.
 */
export function isReadOnlyRequest(candidate: BashNetworkRequestCandidate): boolean {
  if (candidate.unsupportedReason) return false;

  const rules = readRules(candidate.cli);
  if (!rules) return false;

  // A redirection writes a local file and a comment is not an argument: neither is part of the request.
  const tokens = parseBashSegmentWords(candidate.segment).words;
  const cliIndex = tokens.findIndex((token) => (token.split("/").pop() ?? "").toLowerCase() === candidate.cli);
  if (cliIndex === -1) return false;

  return hasOnlyReadOnlyArguments(tokens.slice(cliIndex + 1), rules);
}

function readRules(cli: BashNetworkRequestCandidate["cli"]): ReadOnlyOptionRules | null {
  if (cli === "curl") return CURL_READ_ONLY_RULES;
  if (cli === "wget") return WGET_READ_ONLY_RULES;

  return null;
}

function hasOnlyReadOnlyArguments(tokens: string[], rules: ReadOnlyOptionRules): boolean {
  let optionParsing = true;
  let tokenIndex = 0;

  while (tokenIndex < tokens.length) {
    const token = tokens[tokenIndex] ?? "";
    if (optionParsing && token === "--") {
      optionParsing = false;
      tokenIndex += 1;
      continue;
    }
    if (optionParsing && /^-./u.test(token)) {
      const consumed = token.startsWith("--") ? readLongOption(tokens, tokenIndex, rules) : readShortCluster(tokens, tokenIndex, rules);
      if (consumed === 0) return false;

      tokenIndex += consumed;
      continue;
    }
    // A URL: one built from a variable or a command substitution can carry what that expansion reads.
    if (hasShellExpansion(token)) return false;

    tokenIndex += 1;
  }

  return true;
}

// How many tokens a harmless long option covers. Zero: the option is not a known harmless one.
function readLongOption(tokens: string[], tokenIndex: number, rules: ReadOnlyOptionRules): number {
  const token = tokens[tokenIndex] ?? "";
  const separatorIndex = token.indexOf("=");
  const optionName = separatorIndex === -1 ? token : token.slice(0, separatorIndex);
  if (separatorIndex === -1 && rules.longFlags.has(optionName)) return 1;
  if (!rules.longValueOptions.has(optionName)) return 0;

  const value = separatorIndex === -1 ? tokens[tokenIndex + 1] : token.slice(separatorIndex + 1);
  if (value === undefined || !isHarmlessValue(optionName, value, rules)) return 0;

  return separatorIndex === -1 ? 2 : 1;
}

// How many tokens a harmless short cluster such as "-fsSL" or "-qO-" covers. Zero: a letter is not a known harmless one.
function readShortCluster(tokens: string[], tokenIndex: number, rules: ReadOnlyOptionRules): number {
  const letters = (tokens[tokenIndex] ?? "").slice(1);

  for (let index = 0; index < letters.length; index += 1) {
    const letter = letters[index] ?? "";
    if (rules.prefixedFlags.has(`${letter}${letters[index + 1] ?? ""}`)) {
      index += 1;
      continue;
    }
    if (rules.flagLetters.includes(letter)) continue;
    if (!rules.valueLetters.includes(letter)) return 0;

    const inlineValue = letters.slice(index + 1);
    const value = inlineValue.length > 0 ? inlineValue : tokens[tokenIndex + 1];
    if (value === undefined || !isHarmlessValue(`-${letter}`, value, rules)) return 0;

    return inlineValue.length > 0 ? 1 : 2;
  }

  return 1;
}

function isHarmlessValue(optionName: string, value: string, rules: ReadOnlyOptionRules): boolean {
  if (rules.localFileOptions.has(optionName)) return true;
  if (hasShellExpansion(value)) return false;

  // curl reads "-H @file" from a file and sends its lines.
  return !(HEADER_OPTIONS.has(optionName) && value.trimStart().startsWith("@"));
}

function hasShellExpansion(token: string): boolean {
  return /[`$]/u.test(token);
}
