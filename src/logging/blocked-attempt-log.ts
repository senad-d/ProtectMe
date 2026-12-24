import { constants } from "node:fs";
import { mkdir, open, writeFile, type FileHandle } from "node:fs/promises";
import { basename, dirname, resolve } from "node:path";

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

import type { ProtectMeConfigSourceMetadata, ProtectMeMode } from "../config/index.ts";

export const DEFAULT_COMMAND_SNIPPET_MAX_LENGTH = 240;
export const DEFAULT_RECENT_BLOCKED_HOST_LIMIT = 5;
export const DEFAULT_RECENT_BLOCKED_HOST_SCAN_BYTES = 256 * 1024;
export const DEFAULT_RECENT_BLOCKED_HOST_READ_CHUNK_BYTES = 16 * 1024;
export const BLOCKED_ATTEMPT_LOG_RETENTION_DESCRIPTION =
  "ProtectMe keeps project blocked-attempt logs append-only and project-local; it does not compact, upload, or delete .pi/agent/protectme_log.jsonl automatically, and /protectme reads only a bounded tail window.";
export const REDACTED_LOG_VALUE = "[REDACTED]";
const LOG_FILE_MODE = 0o600;
// A project can ship the log path as a symbolic link. Following it would append command text to any file the
// user can write, so the final path component is never followed. The flag does not exist on Windows.
const LOG_APPEND_FLAGS = constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | (constants.O_NOFOLLOW ?? 0);
// Words that mark a header, an option, a variable, or a JSON key as holding a credential.
const SECRET_NAME_SOURCE = "token|secret|password|passwd|credential|signature|api[_-]?key|private[_-]?key|access[_-]?key|(?:^|[_.-])(?:pass|pwd|sig)(?:$|[_.-])";
const SENSITIVE_HEADER_NAME_PATTERN = new RegExp(`${SECRET_NAME_SOURCE}|-key$|(?:^|-)auth$|cookie$|authorization|session`, "iu");
const SENSITIVE_ASSIGNMENT_NAME_PATTERN = new RegExp(`${SECRET_NAME_SOURCE}|^(?:auth|cookie|key|session)$`, "iu");
const SENSITIVE_LONG_OPTION_NAME_PATTERN = new RegExp(
  `${SECRET_NAME_SOURCE}|bearer|^--(?:auth|pass|proxy-pass|proxy-user|user|cert|proxy-cert|cookie)$`,
  "iu",
);
const SENSITIVE_JSON_KEY_PATTERN = new RegExp(`${SECRET_NAME_SOURCE}|authorization`, "iu");
// Where a named value starts: the name is group 1, and the match ends where the value begins. Each pattern
// starts at a word boundary or a fixed character, and the name is tested apart. One pattern with the keyword
// between two repeats would rescan a long word from every position, and a large command would stall the tool call.
const HEADER_VALUE_START_PATTERN = /(?<![\w-])([\w-]+):\s*['"]?/gu;
// "NAME=value", and the PowerShell and hashtable spellings "$env:NAME = value" and "'name' = value".
const ASSIGNMENT_VALUE_START_PATTERN = /(?:^|(?<=[?&\s'":$@{;,(]))([\w.-]+)['"]?\s*=\s*['"]?/gu;
const LONG_OPTION_VALUE_START_PATTERN = /(?<![\w-])(--[\w-]+)(?:=|\s+)['"]?/gu;
const JSON_VALUE_START_PATTERN = /\\?"([\w.-]+)\\?"\s*:\s*(?:\[\s*)?\\?"/gu;
// "-b name=value" and "--cookie name=value" send a cookie. A cookie file name holds no "=".
const COOKIE_OPTION_PATTERN = /((?:^|\s)(?:-b|--cookie)(?:=|\s+)['"]?)[^'"\s=]+=[^'"\s]+/gu;
// "mysql -pSECRET" and "sshpass -p SECRET" take a password in the open.
const CLIENT_PASSWORD_PATTERN = /((?<![\w-])(?:(?:mysql|mariadb|mysqldump|mysqladmin)(?![\w-])[^|;&\n]{0,300}?\s-p|sshpass\s+-p\s*))([^\s'"]+)/gu;
const QUERY_KEY_MAX_LENGTH = 128;
const QUOTED_VALUE_MAX_LENGTH = 4096;
const HEADER_VALUE_PATTERN = /[^'"\n]+/yu;
const ASSIGNMENT_VALUE_PATTERN = /[^&\s'"]+/yu;
const LONG_OPTION_VALUE_PATTERN = /[^'"\s]+/yu;
const JSON_VALUE_PATTERN = /[^"\\]+/yu;
// Credentials recognizable by their own shape, wherever they stand: GitHub, GitLab, OpenAI and Anthropic, Slack,
// AWS, Google, npm, and Hugging Face tokens, JSON Web Tokens, and a value after "Bearer" or "Basic".
const TOKEN_FAMILIES = [
  /gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|glpat-[\w-]{16,}/u, // Source control
  /sk-[\w-]{20,}|hf_[A-Za-z0-9]{30,}/u, // AI services
  /xox[abposr]-[\w-]{10,}/u, // Slack
  /A[KS]IA[0-9A-Z]{16}|AIza[\w-]{30,}/u, // Cloud providers
  /npm_[A-Za-z0-9]{30,}/u,
  /eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{4,}/u, // JWT
];
// Match in one pass so a token containing another token shape is redacted from its earliest start.
const KNOWN_TOKEN_PATTERN = new RegExp(String.raw`(?<![\w-])(?:${TOKEN_FAMILIES.map(({ source }) => source).join("|")})`, "gu");
const AUTH_SCHEME_VALUE_PATTERN = /\b((?:bearer|basic)\s+)[\w.~+/=-]{8,}/giu;
const URL_SCHEME_SEPARATOR = "://";
const SENSITIVE_EXACT_LOG_KEYS = new Set([
  "auth",
  "authorization",
  "cookie",
  "key",
  "password",
  "passwd",
  "secret",
  "session",
  "sessionid",
  "token",
  "x-api-key",
]);
export const BLOCKED_ATTEMPT_LOG_OUTCOMES = [
  "blocked",
  "denied",
  "threat_listed",
  "prompt_denied_once",
  "prompt_denied_session",
  "prompt_denied_project",
  "prompt_denied_global",
  "prompt_error",
  "prompt_unavailable",
] as const;
export const NON_BLOCKED_ATTEMPT_OUTCOMES = [
  "allowed",
  "prompt_allowed_once",
  "prompt_allowed_session",
  "prompt_allowed_project",
  "prompt_allowed_global",
] as const;

export type BlockedAttemptLogOutcome = (typeof BLOCKED_ATTEMPT_LOG_OUTCOMES)[number];
export type NonBlockedAttemptOutcome = (typeof NON_BLOCKED_ATTEMPT_OUTCOMES)[number];
export type ProtectMeRequestAttemptOutcome = BlockedAttemptLogOutcome | NonBlockedAttemptOutcome;

export interface CommandSnippetMetadata {
  snippet: string;
  truncated: boolean;
  redacted: boolean;
  originalLength: number;
  redactedLength: number;
  maxLength: number;
  omittedCharacters: number;
}

export interface BlockedAttemptLogEntry {
  timestamp: string;
  cwd: string;
  toolName: string;
  commandSnippet: CommandSnippetMetadata;
  rawUrl?: string;
  normalizedUrl?: string;
  host: string;
  attempt: number;
  mode: ProtectMeMode;
  configSources: ProtectMeConfigSourceMetadata[];
  outcome: ProtectMeRequestAttemptOutcome;
}

export interface AppendBlockedAttemptLogInput {
  logPath: string;
  cwd: string;
  toolName: string;
  command: string;
  rawUrl?: string;
  normalizedUrl?: string;
  host: string;
  attempt: number;
  mode: ProtectMeMode;
  configSources: ProtectMeConfigSourceMetadata[];
  outcome: ProtectMeRequestAttemptOutcome;
  timestamp?: string;
  commandSnippetMaxLength?: number;
}

export interface RequestAttemptLogResult {
  logged: boolean;
  entry: BlockedAttemptLogEntry | null;
}

export interface ReadRecentBlockedHostsOptions {
  maxScanBytes?: number;
  chunkBytes?: number;
}

export function buildBlockedAttemptLogEntry(input: AppendBlockedAttemptLogInput): BlockedAttemptLogEntry {
  return {
    timestamp: input.timestamp ?? new Date().toISOString(),
    cwd: input.cwd,
    toolName: input.toolName,
    commandSnippet: buildCommandSnippetMetadata(input.command, input.commandSnippetMaxLength),
    rawUrl: redactSensitiveLogValue(input.rawUrl),
    normalizedUrl: redactSensitiveLogValue(input.normalizedUrl),
    host: input.host,
    attempt: input.attempt,
    mode: input.mode,
    configSources: input.configSources,
    outcome: input.outcome,
  };
}

export function buildCommandSnippetMetadata(
  command: string,
  maxLength = DEFAULT_COMMAND_SNIPPET_MAX_LENGTH,
): CommandSnippetMetadata {
  const redactedCommand = redactSensitiveCommandFragments(command);
  const safeMaxLength = Math.max(1, maxLength);
  const truncated = redactedCommand.length > safeMaxLength;
  const snippet = truncated ? truncateWithMarker(redactedCommand, safeMaxLength) : redactedCommand;

  return {
    snippet,
    truncated,
    redacted: redactedCommand !== command,
    originalLength: command.length,
    redactedLength: redactedCommand.length,
    maxLength: safeMaxLength,
    omittedCharacters: truncated ? redactedCommand.length - snippet.length : 0,
  };
}

export async function appendBlockedAttemptLog(input: AppendBlockedAttemptLogInput): Promise<BlockedAttemptLogEntry> {
  const entry = buildBlockedAttemptLogEntry(input);

  await mkdir(dirname(input.logPath), { recursive: true });
  await ensureBlockedAttemptLogGitIgnore(input.logPath);

  const handle = await open(input.logPath, LOG_APPEND_FLAGS, LOG_FILE_MODE);
  try {
    await handle.appendFile(`${JSON.stringify(entry)}\n`, "utf8");
  } finally {
    await handle.close();
  }

  return entry;
}

async function ensureBlockedAttemptLogGitIgnore(logPath: string): Promise<void> {
  try {
    await writeFile(resolve(dirname(logPath), ".gitignore"), `${basename(logPath)}\n`, { encoding: "utf8", flag: "wx" });
  } catch {
    // An existing .gitignore is left untouched, and a failed write must not block audit logging.
  }
}

// Logs every outcome but "allowed": a request to a listed host leaves no line, an allow from the prompt does.
export async function appendProtectMeRequestAttemptLog(
  input: AppendBlockedAttemptLogInput,
): Promise<RequestAttemptLogResult> {
  if (input.outcome === "allowed") {
    return {
      logged: false,
      entry: null,
    };
  }

  const entry = await appendBlockedAttemptLog(input);

  return {
    logged: true,
    entry,
  };
}

export async function readRecentBlockedHosts(
  logPath: string,
  limit = DEFAULT_RECENT_BLOCKED_HOST_LIMIT,
  options: ReadRecentBlockedHostsOptions = {},
): Promise<string[]> {
  const readLimit = normalizeRecentBlockedHostLimit(limit);
  if (readLimit === 0) return [];

  const maxScanBytes = normalizePositiveInteger(options.maxScanBytes, DEFAULT_RECENT_BLOCKED_HOST_SCAN_BYTES);
  const chunkBytes = Math.min(
    maxScanBytes,
    normalizePositiveInteger(options.chunkBytes, DEFAULT_RECENT_BLOCKED_HOST_READ_CHUNK_BYTES),
  );

  try {
    const handle = await open(logPath, "r");

    try {
      return await readRecentBlockedHostsFromHandle(handle, readLimit, maxScanBytes, chunkBytes);
    } finally {
      await handle.close();
    }
  } catch (error) {
    if (isMissingFileError(error)) return [];
    return [];
  }
}

export function extractRecentBlockedHosts(
  jsonlText: string,
  limit = DEFAULT_RECENT_BLOCKED_HOST_LIMIT,
): string[] {
  const readLimit = normalizeRecentBlockedHostLimit(limit);
  if (readLimit === 0) return [];

  const hosts: string[] = [];
  const seenHosts = new Set<string>();
  const lines = jsonlText.trim().split("\n").filter(Boolean);

  for (let index = lines.length - 1; index >= 0; index -= 1) {
    addRecentBlockedHostFromLine(lines[index]!, hosts, seenHosts, readLimit);
    if (hosts.length >= readLimit) break;
  }

  return hosts;
}

export function redactSensitiveCommandFragments(command: string): string {
  return redactSensitiveLogText(command);
}

export function redactSensitiveLogText(text: string): string {
  const withoutKnownTokens = text.replace(KNOWN_TOKEN_PATTERN, REDACTED_LOG_VALUE).replace(AUTH_SCHEME_VALUE_PATTERN, `$1${REDACTED_LOG_VALUE}`);
  const withoutJsonSecrets = redactNamedValues(withoutKnownTokens, JSON_VALUE_START_PATTERN, SENSITIVE_JSON_KEY_PATTERN, JSON_VALUE_PATTERN);

  return redactSensitiveOptionValues(redactSecretAssignments(redactSensitiveHeaders(redactUrlCredentialsAndQuerySecrets(withoutJsonSecrets))));
}

export function redactSensitiveLogValue(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;

  return redactSensitiveLogText(value);
}

async function readRecentBlockedHostsFromHandle(
  handle: FileHandle,
  limit: number,
  maxScanBytes: number,
  chunkBytes: number,
): Promise<string[]> {
  const hosts: string[] = [];
  const seenHosts = new Set<string>();
  const stats = await handle.stat();
  let carry = "";

  for await (const chunkText of readTextChunksFromEnd(handle, stats.size, maxScanBytes, chunkBytes)) {
    carry = collectRecentBlockedHostsFromChunk(chunkText, carry, hosts, seenHosts, limit);
    if (hosts.length >= limit) return hosts;
  }

  if (stats.size <= maxScanBytes) addRecentBlockedHostFromLine(carry, hosts, seenHosts, limit);

  return hosts;
}

async function* readTextChunksFromEnd(
  handle: FileHandle,
  size: number,
  maxScanBytes: number,
  chunkBytes: number,
): AsyncGenerator<string> {
  const firstOffset = Math.max(0, size - maxScanBytes);
  let offset = size;

  while (offset > firstOffset) {
    const bytesToRead = Math.min(chunkBytes, offset - firstOffset);
    offset -= bytesToRead;
    // Async generators await yielded promises; the consumer can stop before another read starts.
    yield readTextChunk(handle, offset, bytesToRead);
  }
}

async function readTextChunk(handle: FileHandle, offset: number, bytesToRead: number): Promise<string> {
  const buffer = Buffer.allocUnsafe(bytesToRead);
  const result = await handle.read(buffer, 0, bytesToRead, offset);

  return buffer.subarray(0, result.bytesRead).toString("utf8");
}

function collectRecentBlockedHostsFromChunk(
  chunkText: string,
  carry: string,
  hosts: string[],
  seenHosts: Set<string>,
  limit: number,
): string {
  const lines = `${chunkText}${carry}`.split("\n");
  const nextCarry = lines.shift() ?? "";

  for (let index = lines.length - 1; index >= 0; index -= 1) {
    addRecentBlockedHostFromLine(lines[index]!, hosts, seenHosts, limit);
    if (hosts.length >= limit) break;
  }

  return nextCarry;
}

function addRecentBlockedHostFromLine(line: string, hosts: string[], seenHosts: Set<string>, limit: number): void {
  if (hosts.length >= limit) return;

  const host = readHostFromLogLine(line);
  if (!host || seenHosts.has(host)) return;

  seenHosts.add(host);
  hosts.push(host);
}

function readHostFromLogLine(line: string): string | null {
  try {
    const value = JSON.parse(line) as unknown;
    if (!isRecord(value) || typeof value.host !== "string") return null;
    // A request the user allowed in the prompt is logged too, and is not a blocked host.
    if ((NON_BLOCKED_ATTEMPT_OUTCOMES as readonly unknown[]).includes(value.outcome)) return null;

    return sanitizeLogCellText(value.host);
  } catch {
    return null;
  }
}

function normalizeRecentBlockedHostLimit(limit: number): number {
  if (!Number.isFinite(limit)) return DEFAULT_RECENT_BLOCKED_HOST_LIMIT;

  return Math.max(0, Math.floor(limit));
}

function normalizePositiveInteger(value: number | undefined, fallback: number): number {
  if (value === undefined || !Number.isFinite(value)) return fallback;

  return Math.max(1, Math.floor(value));
}

function isMissingFileError(error: unknown): boolean {
  return error instanceof Error && "code" in error && (error as NodeJS.ErrnoException).code === "ENOENT";
}

function sanitizeLogCellText(value: string): string {
  let sanitizedValue = "";

  for (const character of value) sanitizedValue += isControlCharacter(character) ? " " : character;

  return sanitizedValue.trim();
}

function truncateWithMarker(command: string, maxLength: number): string {
  const marker = "…[truncated]";
  if (maxLength <= marker.length) return marker.slice(0, maxLength);

  return `${command.slice(0, maxLength - marker.length)}${marker}`;
}

function redactUrlCredentialsAndQuerySecrets(text: string): string {
  return redactSensitiveQueryParameters(redactUrlUserInfo(text));
}

function redactUrlUserInfo(text: string): string {
  const redactedSegments: string[] = [];
  let cursor = 0;
  let separatorIndex = text.indexOf(URL_SCHEME_SEPARATOR);

  while (separatorIndex !== -1) {
    const userInfoStart = separatorIndex + URL_SCHEME_SEPARATOR.length;
    const atIndex = hasUrlSchemeBeforeSeparator(text, separatorIndex) ? findUrlUserInfoAtIndex(text, userInfoStart) : null;

    if (atIndex !== null) {
      redactedSegments.push(text.slice(cursor, userInfoStart), REDACTED_LOG_VALUE, "@");
      cursor = atIndex + 1;
    }

    separatorIndex = text.indexOf(URL_SCHEME_SEPARATOR, userInfoStart);
  }

  if (redactedSegments.length === 0) return text;

  return `${redactedSegments.join("")}${text.slice(cursor)}`;
}

function hasUrlSchemeBeforeSeparator(text: string, separatorIndex: number): boolean {
  for (let index = separatorIndex - 1; index >= 0; index -= 1) {
    const character = text[index]!;
    if (!isUrlSchemeCharacter(character)) return containsAsciiLetter(text, index + 1, separatorIndex);
  }

  return containsAsciiLetter(text, 0, separatorIndex);
}

function containsAsciiLetter(text: string, startIndex: number, endIndex: number): boolean {
  for (let index = startIndex; index < endIndex; index += 1) {
    if (isAsciiLetter(text[index]!)) return true;
  }

  return false;
}

function findUrlUserInfoAtIndex(text: string, startIndex: number): number | null {
  for (let index = startIndex; index < text.length; index += 1) {
    const character = text[index]!;
    if (character === "@") return index === startIndex ? null : index;
    if (isUrlUserInfoDelimiter(character)) return null;
  }

  return null;
}

function isUrlSchemeCharacter(character: string): boolean {
  return isAsciiLetter(character) || isAsciiDigit(character) || character === "+" || character === "." || character === "-";
}

function isUrlUserInfoDelimiter(character: string): boolean {
  return character === "/" || character === "?" || character === "#" || character === "'" || character === '"' || isWhitespaceCharacter(character);
}

function isAsciiLetter(character: string): boolean {
  const codePoint = character.codePointAt(0) ?? 0;

  return (codePoint >= 65 && codePoint <= 90) || (codePoint >= 97 && codePoint <= 122);
}

function isAsciiDigit(character: string): boolean {
  const codePoint = character.codePointAt(0) ?? 0;

  return codePoint >= 48 && codePoint <= 57;
}

function isWhitespaceCharacter(character: string): boolean {
  return character.trim() === "";
}

function redactSensitiveQueryParameters(text: string): string {
  const redactedSegments: string[] = [];
  let cursor = 0;
  let scanIndex = 0;

  while (scanIndex < text.length) {
    const prefixIndex = findNextQueryParameterPrefixIndex(text, scanIndex);
    if (prefixIndex === null) break;

    const parameter = readQueryParameterAt(text, prefixIndex);
    if (parameter === null) {
      scanIndex = prefixIndex + 1;
      continue;
    }

    if (isSensitiveKey(parameter.key)) {
      redactedSegments.push(text.slice(cursor, parameter.valueStart), REDACTED_LOG_VALUE);
      cursor = parameter.valueEnd;
    }

    scanIndex = Math.max(parameter.valueEnd, prefixIndex + 1);
  }

  if (redactedSegments.length === 0) return text;

  return `${redactedSegments.join("")}${text.slice(cursor)}`;
}

function findNextQueryParameterPrefixIndex(text: string, startIndex: number): number | null {
  for (let index = startIndex; index < text.length; index += 1) {
    const character = text[index]!;
    if (character === "?" || character === "&") return index;
  }

  return null;
}

function readQueryParameterAt(
  text: string,
  prefixIndex: number,
): { key: string; valueStart: number; valueEnd: number } | null {
  const keyStart = prefixIndex + 1;
  const separatorIndex = findQueryKeyValueSeparatorIndex(text, keyStart);
  if (separatorIndex === null || separatorIndex === keyStart) return null;

  return {
    key: text.slice(keyStart, separatorIndex),
    valueStart: separatorIndex + 1,
    valueEnd: findQueryValueEndIndex(text, separatorIndex + 1),
  };
}

// A key is short. Without the bound, every "?" of a long run would scan to the end of the text.
function findQueryKeyValueSeparatorIndex(text: string, startIndex: number): number | null {
  const scanEnd = Math.min(text.length, startIndex + QUERY_KEY_MAX_LENGTH);

  for (let index = startIndex; index < scanEnd; index += 1) {
    const character = text[index]!;
    if (character === "=") return index;
    if (isQueryParameterTerminator(character) || character === "?") return null;
  }

  return null;
}

function findQueryValueEndIndex(text: string, startIndex: number): number {
  for (let index = startIndex; index < text.length; index += 1) {
    if (isQueryParameterTerminator(text[index]!)) return index;
  }

  return text.length;
}

function isQueryParameterTerminator(character: string): boolean {
  return character === "&" || character === "#" || character === "'" || character === '"' || isWhitespaceCharacter(character);
}

function redactSensitiveHeaders(command: string): string {
  return redactGenericSensitiveHeaders(redactAuthorizationHeaders(command));
}

function redactAuthorizationHeaders(command: string): string {
  return command.replace(/((?:proxy-)?authorization:\s*(?:bearer|basic)\s+)[^\s'"]+/giu, `$1${REDACTED_LOG_VALUE}`);
}

function redactGenericSensitiveHeaders(command: string): string {
  return redactNamedValues(command, HEADER_VALUE_START_PATTERN, SENSITIVE_HEADER_NAME_PATTERN, HEADER_VALUE_PATTERN);
}

function redactSecretAssignments(command: string): string {
  return redactNamedValues(command, ASSIGNMENT_VALUE_START_PATTERN, SENSITIVE_ASSIGNMENT_NAME_PATTERN, ASSIGNMENT_VALUE_PATTERN);
}

// Replaces the value behind every name that marks a credential, as in "X-Auth-Token: value" or "API_KEY=value".
function redactNamedValues(text: string, valueStartPattern: RegExp, sensitiveNamePattern: RegExp, valuePattern: RegExp): string {
  let redactedText = "";
  let cursor = 0;

  for (const match of text.matchAll(valueStartPattern)) {
    const valueStart = match.index + match[0].length;
    if (valueStart < cursor || !sensitiveNamePattern.test(match[1] ?? "")) continue;

    const value = readQuotedValue(text, match[0], valueStart) ?? readPatternValue(text, valuePattern, valueStart);
    if (value.length === 0 || value === REDACTED_LOG_VALUE) continue;

    redactedText += `${text.slice(cursor, valueStart)}${REDACTED_LOG_VALUE}`;
    cursor = valueStart + value.length;
  }

  return cursor === 0 ? text : `${redactedText}${text.slice(cursor)}`;
}

// A value that opens with a quote runs to the same quote, blanks included: "me:pass word".
function readQuotedValue(text: string, valueStart: string, startIndex: number): string | null {
  const quote = valueStart.at(-1);
  if (quote !== "'" && quote !== '"') return null;
  if (text[startIndex - 2] === "\\") return null;

  const endIndex = text.indexOf(quote, startIndex);

  return endIndex !== -1 && endIndex - startIndex <= QUOTED_VALUE_MAX_LENGTH ? text.slice(startIndex, endIndex) : null;
}

function readPatternValue(text: string, valuePattern: RegExp, startIndex: number): string {
  valuePattern.lastIndex = startIndex;

  return valuePattern.exec(text)?.[0] ?? "";
}

function redactSensitiveOptionValues(command: string): string {
  const withoutClientPasswords = command.replace(COOKIE_OPTION_PATTERN, `$1${REDACTED_LOG_VALUE}`).replace(CLIENT_PASSWORD_PATTERN, `$1${REDACTED_LOG_VALUE}`);

  return redactShortSensitiveOptionValues(redactLongSensitiveOptionValues(withoutClientPasswords));
}

function redactLongSensitiveOptionValues(command: string): string {
  return redactNamedValues(command, LONG_OPTION_VALUE_START_PATTERN, SENSITIVE_LONG_OPTION_NAME_PATTERN, LONG_OPTION_VALUE_PATTERN);
}

function redactShortSensitiveOptionValues(command: string): string {
  return command.replace(/(^|\s)(-[Uua](?:=|\s+)?)(?:(')[^']*'|(")[^"]*"|[^'"\s]+)/gu, (_match, start: string, option: string, single = "", double = "") => {
    const quote = `${single}${double}`;

    return `${start}${option}${quote}${REDACTED_LOG_VALUE}${quote}`;
  });
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isControlCharacter(character: string): boolean {
  const codePoint = character.codePointAt(0) ?? 0;

  return codePoint <= 31 || (codePoint >= 127 && codePoint <= 159);
}

function isSensitiveKey(key: string): boolean {
  const normalizedKey = key.toLowerCase();

  return (
    SENSITIVE_EXACT_LOG_KEYS.has(normalizedKey) ||
    isSeparatedSensitiveKey(normalizedKey, "access", "token") ||
    isSeparatedSensitiveKey(normalizedKey, "api", "key") ||
    isSeparatedSensitiveKey(normalizedKey, "client", "secret") ||
    isSeparatedSensitiveKey(normalizedKey, "id", "token")
  );
}

function isSeparatedSensitiveKey(key: string, prefix: string, suffix: string): boolean {
  return key === `${prefix}${suffix}` || key === `${prefix}_${suffix}` || key === `${prefix}-${suffix}`;
}

/**
 * Register the blocked-attempt logging helper module with the composition root.
 *
 * JSONL entry construction, redaction, append, and bounded recent-host read helpers are exposed above.
 * Runtime event handlers call those helpers when blocking attempts; this module
 * does not touch the filesystem or attach Pi hooks at startup.
 */
export function registerBlockedAttemptLogging(_pi: ExtensionAPI) {
  // Logging helpers are imported by runtime modules; no Pi hooks are required here.
}
