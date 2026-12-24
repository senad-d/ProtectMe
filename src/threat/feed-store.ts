import { createHash } from "node:crypto";
import { mkdir, open, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import type { EffectiveThreatFeedsConfig, ProtectMeThreatFeedSource } from "../config/index.ts";
import {
  buildThreatFeedIndex,
  findThreatFeedMatch,
  parseThreatFeedText,
  type ThreatFeedEntries,
  type ThreatFeedIndex,
  type ThreatFeedMatch,
} from "./feed-parser.ts";

export const THREAT_FEED_CACHE_FILE_NAME = "protectme-threat-feeds.json";
// Pi sets it for "--offline": no network operations of its own. ProtectMe then reads the cache and never downloads.
export const PI_OFFLINE_ENV = "PI_OFFLINE";

const CACHE_VERSION = 1;
const CACHE_FILE_MODE = 0o600;
const MAX_FEED_BYTES = 16 * 1024 * 1024;
const MAX_FEED_ENTRIES = 400_000;
const FETCH_TIMEOUT_MS = 30_000;
const LOCK_STALE_MS = 10 * 60_000;
const HOUR_MS = 3_600_000;
// The cache counts as out of date for the user once it is this many refresh intervals old, or a week, whichever is longer.
const STALE_WARNING_INTERVALS = 3;
const STALE_WARNING_MIN_MS = 7 * 24 * HOUR_MS;
// A refresh in which a source failed is tried again after this long, not after the whole refresh interval.
const FAILED_SOURCE_RETRY_MS = HOUR_MS;
const FEED_USER_AGENT = "protectme-threat-feeds";
const NEVER_UPDATED = new Date(0).toISOString();

// What the last refresh got from one source. Kept in the small summary file, without the entries.
export interface ThreatFeedSourceSummary {
  name: string;
  // The host the list came from. The full address can hold a personal key, so it is never stored or shown.
  host: string;
  entryCount: number;
  fetchedAt: string | null;
  error?: string;
  truncated?: boolean;
}

export interface ThreatFeedSummary {
  version: number;
  // Changes when the configured sources change, so a new source is fetched at once.
  sourcesKey: string;
  updatedAt: string;
  sources: ThreatFeedSourceSummary[];
}

export interface ThreatFeedStatus {
  enabled: boolean;
  // Null until the first refresh has finished.
  updatedAt: string | null;
  entryCount: number;
  // True when there is no data, or the data is older than a few refresh intervals.
  stale: boolean;
  sources: ThreatFeedSourceSummary[];
}

export interface ThreatFeedServiceOptions {
  fetchText?(url: string, signal: AbortSignal): Promise<string>;
  now?(): number;
  isOffline?(): boolean;
}

export interface ThreatFeedService {
  // The feed that lists the host, read from the cache on disk. Never waits for the network.
  match(host: string, settings: EffectiveThreatFeedsConfig, agentDir: string): Promise<ThreatFeedMatch | null>;
  // Downloads the feeds when the cache is older than the refresh interval or the sources changed. Resolves to
  // null when nothing was due, another refresh is running, or Pi is offline. force skips the age check.
  refreshIfStale(settings: EffectiveThreatFeedsConfig, agentDir: string, force?: boolean): Promise<ThreatFeedSummary | null>;
  status(settings: EffectiveThreatFeedsConfig, agentDir: string): Promise<ThreatFeedStatus>;
  // Ends a download in flight, so a closing session does not wait for it.
  stop(): void;
}

interface ThreatFeedCacheFile {
  version: number;
  sources: (ThreatFeedEntries & { name: string })[];
}

interface LoadedIndexes {
  cachePath: string;
  modifiedAt: number;
  indexes: ThreatFeedIndex[];
}

let defaultService: ThreatFeedService | null = null;

export function getDefaultThreatFeedService(): ThreatFeedService {
  defaultService ??= createThreatFeedService();

  return defaultService;
}

export function resolveThreatFeedCachePath(agentDir: string): string {
  return resolve(agentDir, THREAT_FEED_CACHE_FILE_NAME);
}

export function resolveThreatFeedSummaryPath(cachePath: string): string {
  return cachePath.replace(/\.json$/u, ".meta.json");
}

export function createThreatFeedService(options: ThreatFeedServiceOptions = {}): ThreatFeedService {
  const fetchText = options.fetchText ?? fetchThreatFeedText;
  const now = options.now ?? Date.now;
  const isOffline = options.isOffline ?? isPiOffline;
  let loaded: LoadedIndexes | null = null;
  let refreshing: Promise<ThreatFeedSummary | null> | null = null;
  let abortController: AbortController | null = null;

  async function loadIndexes(cachePath: string): Promise<ThreatFeedIndex[]> {
    const modifiedAt = await readModifiedAt(cachePath);
    if (modifiedAt === null) return [];
    if (loaded?.cachePath === cachePath && loaded.modifiedAt === modifiedAt) return loaded.indexes;

    const sources = await readCachedSources(cachePath);
    loaded = { cachePath, modifiedAt, indexes: sources.map((feedSource) => buildThreatFeedIndex(feedSource.name, feedSource)) };

    return loaded.indexes;
  }

  async function refresh(settings: EffectiveThreatFeedsConfig, cachePath: string): Promise<ThreatFeedSummary | null> {
    const lockPath = `${cachePath}.lock`;
    if (!(await acquireLock(lockPath, now()))) return null;

    abortController = new AbortController();
    try {
      return await downloadThreatFeeds(settings.sources, cachePath, fetchText, abortController.signal, new Date(now()).toISOString());
    } finally {
      abortController = null;
      await rm(lockPath, { force: true });
    }
  }

  return {
    async match(host, settings, agentDir) {
      if (!settings.enabled) return null;

      const configured = new Set(settings.sources.map((feedSource) => feedSource.name));
      const indexes = (await loadIndexes(resolveThreatFeedCachePath(agentDir))).filter((index) => configured.has(index.name));

      return findThreatFeedMatch(host, indexes);
    },
    async refreshIfStale(settings, agentDir, force = false) {
      if (!settings.enabled || settings.sources.length === 0 || isOffline()) return null;
      if (refreshing) return refreshing;

      const cachePath = resolveThreatFeedCachePath(agentDir);
      const summary = await readSummary(resolveThreatFeedSummaryPath(cachePath));
      if (!force && summary !== null && !isRefreshDue(summary, settings, now())) return null;

      refreshing = refresh(settings, cachePath).finally(() => {
        refreshing = null;
      });

      return refreshing;
    },
    async status(settings, agentDir) {
      const summary = await readSummary(resolveThreatFeedSummaryPath(resolveThreatFeedCachePath(agentDir)));
      const sources = summary?.sources ?? [];
      const age = summary ? now() - Date.parse(summary.updatedAt) : Number.POSITIVE_INFINITY;

      return {
        enabled: settings.enabled,
        updatedAt: summary && summary.updatedAt !== NEVER_UPDATED ? summary.updatedAt : null,
        entryCount: sources.reduce((total, feedSource) => total + feedSource.entryCount, 0),
        // A time in the future is a wrong clock or a damaged file, not fresh data.
        stale: !(age >= 0 && age <= Math.max(STALE_WARNING_MIN_MS, settings.refreshHours * HOUR_MS * STALE_WARNING_INTERVALS)),
        sources,
      };
    },
    stop() {
      abortController?.abort();
    },
  };
}

// Downloads every source and writes the cache. A source that fails keeps the entries of its last good download.
// Null: the download was stopped, and the files on disk are as they were.
export async function downloadThreatFeeds(
  sources: readonly ProtectMeThreatFeedSource[],
  cachePath: string,
  fetchText: (url: string, signal: AbortSignal) => Promise<string>,
  signal: AbortSignal,
  fetchedAt: string,
): Promise<ThreatFeedSummary | null> {
  const previousSources = await readCachedSources(cachePath);
  const previousSummary = await readSummary(resolveThreatFeedSummaryPath(cachePath));
  const results = await Promise.all(
    sources.map(async (feedSource) => {
      const kept = previousSources.find((candidate) => candidate.name === feedSource.name);
      const keptSummary = previousSummary?.sources.find((candidate) => candidate.name === feedSource.name);

      try {
        const parsed = parseThreatFeedText(await fetchText(feedSource.url, signal), MAX_FEED_ENTRIES);

        return { entries: parsed, summary: buildSourceSummary(feedSource, parsed, fetchedAt, parsed.truncated ? { truncated: true } : {}) };
      } catch (error) {
        const entries = kept ?? { domains: [], addresses: [], ranges: [] };

        return { entries, summary: buildSourceSummary(feedSource, entries, keptSummary?.fetchedAt ?? null, { error: describeFetchError(error) }) };
      }
    }),
  );
  const cache: ThreatFeedCacheFile = {
    version: CACHE_VERSION,
    sources: results.map(({ entries, summary }) => ({ name: summary.name, domains: entries.domains, addresses: entries.addresses, ranges: entries.ranges })),
  };
  // A session that ends in the middle of a download must not record the unfinished lists as failed and current.
  if (signal.aborted) return null;

  // When every source failed nothing is newer than before, so the next session tries again.
  const anySucceeded = results.some((result) => result.summary.error === undefined);
  const summary: ThreatFeedSummary = {
    version: CACHE_VERSION,
    sourcesKey: buildSourcesKey(sources),
    updatedAt: anySucceeded ? fetchedAt : (previousSummary?.updatedAt ?? NEVER_UPDATED),
    sources: results.map((result) => result.summary),
  };

  await mkdir(dirname(cachePath), { recursive: true });
  await writeFileAtomically(cachePath, JSON.stringify(cache));
  await writeFileAtomically(resolveThreatFeedSummaryPath(cachePath), `${JSON.stringify(summary, null, 2)}\n`);

  return summary;
}

// Reads one list: an "https://" address over the network, or a "file://" address from disk.
export async function fetchThreatFeedText(url: string, signal: AbortSignal): Promise<string> {
  if (/^file:\/\//iu.test(url)) {
    const path = fileURLToPath(url);
    if ((await stat(path)).size > MAX_FEED_BYTES) throw new Error(`the list is larger than ${MAX_FEED_BYTES} bytes`);

    return readFile(path, "utf8");
  }

  const response = await fetch(url, {
    redirect: "follow",
    signal: AbortSignal.any([signal, AbortSignal.timeout(FETCH_TIMEOUT_MS)]),
    headers: { "user-agent": FEED_USER_AGENT },
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  if (!/^https:/iu.test(response.url)) throw new Error("the list was redirected away from https");

  return readLimitedBody(response);
}

async function readLimitedBody(response: Response): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) return "";

  const decoder = new TextDecoder();
  let text = "";
  let receivedBytes = 0;

  for (;;) {
    const { done, value } = await reader.read();
    if (done) return text + decoder.decode();

    receivedBytes += value.byteLength;
    if (receivedBytes > MAX_FEED_BYTES) {
      await reader.cancel();
      throw new Error(`the list is larger than ${MAX_FEED_BYTES} bytes`);
    }
    text += decoder.decode(value, { stream: true });
  }
}

function buildSourceSummary(
  feedSource: ProtectMeThreatFeedSource,
  entries: ThreatFeedEntries,
  fetchedAt: string | null,
  extra: Pick<ThreatFeedSourceSummary, "error" | "truncated">,
): ThreatFeedSourceSummary {
  return {
    name: feedSource.name,
    host: readSourceHost(feedSource.url),
    entryCount: entries.domains.length + entries.addresses.length + entries.ranges.length,
    fetchedAt,
    ...extra,
  };
}

function isRefreshDue(summary: ThreatFeedSummary, settings: EffectiveThreatFeedsConfig, now: number): boolean {
  if (summary.sourcesKey !== buildSourcesKey(settings.sources)) return true;

  const age = now - Date.parse(summary.updatedAt);
  const anyFailed = summary.sources.some((feedSource) => feedSource.error !== undefined);
  const interval = anyFailed ? Math.min(FAILED_SOURCE_RETRY_MS, settings.refreshHours * HOUR_MS) : settings.refreshHours * HOUR_MS;

  // An unreadable time and a time in the future are due too.
  return !(age >= 0 && age < interval);
}

function buildSourcesKey(sources: readonly ProtectMeThreatFeedSource[]): string {
  return createHash("sha256")
    .update(JSON.stringify(sources.map((feedSource) => [feedSource.name, feedSource.url])))
    .digest("hex")
    .slice(0, 16);
}

function readSourceHost(url: string): string {
  try {
    const parsed = new URL(url);

    return parsed.protocol === "file:" ? "local file" : parsed.host;
  } catch {
    return "unknown";
  }
}

// An error text can repeat the address of a source, and an address can hold a personal key. Only the kind of
// failure is kept: the HTTP status, this module's own messages, or the error code.
function describeFetchError(error: unknown): string {
  const message = error instanceof Error ? error.message : "";
  if (/^HTTP \d{3}$/u.test(message) || message.startsWith("the list ")) return message;
  if (error instanceof Error && (error.name === "AbortError" || error.name === "TimeoutError")) return "timed out or stopped";

  const code = readErrorCode(error) ?? readErrorCode(error instanceof Error ? error.cause : undefined);

  return code ?? "download failed";
}

function readErrorCode(error: unknown): string | null {
  const code = typeof error === "object" && error !== null && "code" in error ? error.code : undefined;

  return typeof code === "string" && /^[A-Z][A-Z0-9_]{2,40}$/u.test(code) ? code : null;
}

// The cache and its summary are files on disk: another program or a damaged write can leave any JSON in them.
// Whatever does not have the expected shape is read as absent, so a bad file is replaced by the next download.
async function readCachedSources(cachePath: string): Promise<ThreatFeedCacheFile["sources"]> {
  const cache = await readJsonFile<Partial<ThreatFeedCacheFile>>(cachePath);
  if (cache?.version !== CACHE_VERSION || !Array.isArray(cache.sources)) return [];

  return cache.sources.filter(isRecord).flatMap((feedSource) => {
    if (typeof feedSource.name !== "string") return [];

    return [{ name: feedSource.name, domains: readStrings(feedSource.domains), addresses: readStrings(feedSource.addresses), ranges: readStrings(feedSource.ranges) }];
  });
}

async function readSummary(summaryPath: string): Promise<ThreatFeedSummary | null> {
  const summary = await readJsonFile<Partial<ThreatFeedSummary>>(summaryPath);
  if (summary?.version !== CACHE_VERSION || typeof summary.updatedAt !== "string" || typeof summary.sourcesKey !== "string") return null;
  if (!Array.isArray(summary.sources)) return null;

  const sources = summary.sources.filter(isRecord).flatMap((feedSource): ThreatFeedSourceSummary[] => {
    if (typeof feedSource.name !== "string" || typeof feedSource.entryCount !== "number") return [];

    return [
      {
        name: feedSource.name,
        host: typeof feedSource.host === "string" ? feedSource.host : "unknown",
        entryCount: feedSource.entryCount,
        fetchedAt: typeof feedSource.fetchedAt === "string" ? feedSource.fetchedAt : null,
        ...(typeof feedSource.error === "string" ? { error: feedSource.error } : {}),
        ...(feedSource.truncated === true ? { truncated: true } : {}),
      },
    ];
  });

  return { version: CACHE_VERSION, sourcesKey: summary.sourcesKey, updatedAt: summary.updatedAt, sources };
}

function readStrings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === "string") : [];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

// One refresh at a time across sessions: the lock file is created only when absent. A lock left by a session
// that died is taken over after ten minutes.
async function acquireLock(lockPath: string, now: number): Promise<boolean> {
  await mkdir(dirname(lockPath), { recursive: true });

  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const handle = await open(lockPath, "wx", CACHE_FILE_MODE);
      await handle.close();

      return true;
    } catch {
      const modifiedAt = await readModifiedAt(lockPath);
      if (modifiedAt !== null && now - modifiedAt < LOCK_STALE_MS) return false;

      await rm(lockPath, { force: true });
    }
  }

  return false;
}

async function writeFileAtomically(path: string, text: string): Promise<void> {
  const temporaryPath = `${path}.${process.pid}.${Date.now()}.tmp`;

  await writeFile(temporaryPath, text, { encoding: "utf8", mode: CACHE_FILE_MODE });
  await rename(temporaryPath, path);
}

async function readModifiedAt(path: string): Promise<number | null> {
  try {
    return (await stat(path)).mtimeMs;
  } catch {
    return null;
  }
}

async function readJsonFile<T>(path: string): Promise<T | null> {
  try {
    const value = JSON.parse(await readFile(path, "utf8")) as unknown;

    return typeof value === "object" && value !== null ? (value as T) : null;
  } catch {
    return null;
  }
}

function isPiOffline(): boolean {
  const value = process.env[PI_OFFLINE_ENV];

  return value !== undefined && value !== "" && value !== "0" && value.toLowerCase() !== "false";
}
