import { execFile } from "node:child_process";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { basename, dirname, resolve } from "node:path";
import { promisify } from "node:util";

import { normalizeAllowListEntries } from "../policy/host-matcher.ts";
import { normalizeHostInput } from "../policy/host-normalization.ts";
import { parseCidr } from "../policy/ip-ranges.ts";
import { resolveProtectMeConfigPaths, type ProtectMeConfigPathInput, type ProtectMeConfigPaths } from "./config-paths.ts";
import {
  DEFAULT_PROTECTME_ALLOW_LIST,
  DEFAULT_PROTECTME_MODE,
  DEFAULT_THREAT_FEED_REFRESH_HOURS,
  DEFAULT_THREAT_FEED_SOURCES,
  createDefaultProtectMeConfig,
  type EffectiveProtectMeConfig,
  type EffectiveThreatFeedsConfig,
  type ParsedProtectMeConfig,
  type ProtectMeConfigFile,
  type ProtectMeConfigLoadResult,
  type ProtectMeConfigSource,
  type ProtectMeMode,
  type ProtectMeThreatFeedSource,
  type ProtectMeThreatFeedsConfig,
} from "./config-types.ts";

const CONFIG_JSON_INDENT = 2;
const PROJECT_CONFIG_IGNORED_MESSAGE = "Project config was not read because the current project is not trusted.";
const PROJECT_THREAT_FEEDS_IGNORED_WARNING = "project threatFeeds ignored: threat feed settings are read from the global config only.";
const KNOWN_CONFIG_FIELDS = new Set(["mode", "allowList", "denyList", "threatFeeds"]);
const THREAT_FEED_URL_PATTERN = /^(?:https|file):\/\//iu;
const MIN_THREAT_FEED_REFRESH_HOURS = 1;
const configMutationQueues = new Map<string, Promise<unknown>>();
const execFileAsync = promisify(execFile);
let temporaryConfigWriteCounter = 0;

export type ProtectMeConfigMutation = (config: ProtectMeConfigFile) => ProtectMeConfigFile | Promise<ProtectMeConfigFile>;

// A host, or an address range written as "address/prefix".
export function normalizeConfigAllowListEntry(rawEntry: string): string | null {
  return parseCidr(rawEntry)?.text ?? normalizeHostInput(rawEntry).host;
}

export function normalizeConfigAllowList(entries: string[]): string[] {
  return normalizeAllowListEntries(entries).entries;
}

export async function readProtectMeConfigSource(
  source: ProtectMeConfigSource,
  path: string,
): Promise<ParsedProtectMeConfig> {
  try {
    const text = await readFile(path, "utf8");
    return parseProtectMeConfigText(source, path, text);
  } catch (error) {
    return buildReadErrorConfigSource(source, path, error);
  }
}

export function parseProtectMeConfigText(
  source: ProtectMeConfigSource,
  path: string,
  text: string,
): ParsedProtectMeConfig {
  try {
    return validateProtectMeConfigValue(source, path, JSON.parse(text) as unknown);
  } catch (error) {
    return {
      source,
      path,
      status: "invalid",
      message: buildJsonParseErrorMessage(error),
      config: null,
    };
  }
}

export function mergeProtectMeConfigs(
  globalConfig: ParsedProtectMeConfig,
  projectConfig: ParsedProtectMeConfig,
): EffectiveProtectMeConfig {
  const configSources = [globalConfig, projectConfig];
  const configWarnings = collectConfigWarnings(configSources);
  if (hasFailClosedConfigSource(configSources)) return buildFailClosedEffectiveConfig(configSources, configWarnings);

  const mode = resolveEffectiveMode(globalConfig, projectConfig);
  const modeSource = resolveEffectiveModeSource(globalConfig, projectConfig);
  const allowListMerge = mergeAllowListEntries(globalConfig, projectConfig);
  const warnings = [...configWarnings, ...allowListMerge.warnings];
  if (projectConfig.status === "valid" && projectConfig.config?.threatFeeds) warnings.push(PROJECT_THREAT_FEEDS_IGNORED_WARNING);

  return {
    mode,
    allowList: allowListMerge.allowList,
    denyList: mergeDenyListEntries(configSources, warnings),
    threatFeeds: resolveEffectiveThreatFeeds(globalConfig),
    modeSource,
    allowListSources: allowListMerge.allowListSources,
    configSources,
    warnings,
  };
}

export async function loadProtectMeConfig(input: ProtectMeConfigPathInput | ProtectMeConfigPaths): Promise<ProtectMeConfigLoadResult> {
  const paths = "globalConfigPath" in input ? input : resolveProtectMeConfigPaths(input);
  const globalConfig = await readProtectMeConfigSource("global", paths.globalConfigPath);
  const projectConfig = shouldReadProjectConfig(input)
    ? await readProtectMeConfigSource("project", paths.projectConfigPath)
    : buildIgnoredProjectConfigSource(paths.projectConfigPath);

  return {
    paths,
    globalConfig,
    projectConfig,
    effective: mergeProtectMeConfigs(globalConfig, projectConfig),
  };
}

export async function loadProtectMeConfigWithGlobalDefault(
  input: ProtectMeConfigPathInput | ProtectMeConfigPaths,
): Promise<ProtectMeConfigLoadResult> {
  const paths = "globalConfigPath" in input ? input : resolveProtectMeConfigPaths(input);

  try {
    await ensureGlobalProtectMeConfig(paths);
  } catch (error) {
    const config = await loadProtectMeConfig(input);

    return appendGlobalConfigInitializationWarning(config, error);
  }

  return loadProtectMeConfig(input);
}

export async function ensureGlobalProtectMeConfig(
  paths: Pick<ProtectMeConfigPaths, "globalConfigPath">,
  defaultConfig: ProtectMeConfigFile = createDefaultProtectMeConfig(),
): Promise<boolean> {
  return enqueueConfigMutation(paths.globalConfigPath, () => ensureProtectMeConfigFileUnlocked("global", paths.globalConfigPath, defaultConfig));
}

export async function writeProtectMeConfigFile(path: string, config: ProtectMeConfigFile): Promise<void> {
  await writeProtectMeConfigFileUnlocked(path, config);
}

export async function mutateProtectMeConfigFile(
  source: ProtectMeConfigSource,
  path: string,
  mutation: ProtectMeConfigMutation,
): Promise<ProtectMeConfigFile> {
  return enqueueConfigMutation(path, () => mutateProtectMeConfigFileUnlocked(source, path, mutation));
}

export async function mutateGlobalProtectMeConfig(
  paths: Pick<ProtectMeConfigPaths, "globalConfigPath">,
  mutation: ProtectMeConfigMutation,
): Promise<ProtectMeConfigFile> {
  return mutateProtectMeConfigFile("global", paths.globalConfigPath, mutation);
}

export async function mutateProjectProtectMeConfig(
  paths: Pick<ProtectMeConfigPaths, "projectConfigPath">,
  mutation: ProtectMeConfigMutation,
): Promise<ProtectMeConfigFile> {
  return mutateProtectMeConfigFile("project", paths.projectConfigPath, mutation);
}

export async function writeGlobalProtectMeConfig(
  paths: Pick<ProtectMeConfigPaths, "globalConfigPath">,
  config: ProtectMeConfigFile,
): Promise<void> {
  await writeProtectMeConfigFile(paths.globalConfigPath, config);
}

export async function writeProjectProtectMeConfig(
  paths: Pick<ProtectMeConfigPaths, "projectConfigPath">,
  config: ProtectMeConfigFile,
): Promise<void> {
  await writeProtectMeConfigFile(paths.projectConfigPath, config);
  await ensureProjectConfigGitIgnore(paths.projectConfigPath);
}

interface AllowListMergeResult {
  allowList: string[];
  allowListSources: ProtectMeConfigSource[];
  warnings: string[];
}

function validateProtectMeConfigValue(
  source: ProtectMeConfigSource,
  path: string,
  value: unknown,
): ParsedProtectMeConfig {
  if (!isPlainRecord(value)) return buildInvalidConfigSource(source, path, "Config root must be a JSON object.");

  const mode = validateMode(value.mode);
  if (mode === "invalid") {
    return buildInvalidConfigSource(source, path, 'Config field "mode" must be "block" or "allow" when present.');
  }

  const allowList = validateHostList(value.allowList);
  if (allowList === "invalid") {
    return buildInvalidConfigSource(source, path, 'Config field "allowList" must be an array of strings when present.');
  }

  const denyList = validateHostList(value.denyList);
  if (denyList === "invalid") {
    return buildInvalidConfigSource(source, path, 'Config field "denyList" must be an array of strings when present.');
  }

  const threatFeeds = validateThreatFeeds(value.threatFeeds);
  if (typeof threatFeeds === "string") return buildInvalidConfigSource(source, path, threatFeeds);

  return {
    source,
    path,
    status: "valid",
    config: { ...readUnknownConfigFields(value), ...buildConfigFile(mode, allowList, denyList, threatFeeds) },
  };
}

// Fields this version does not know are kept, so a save does not drop what another version or program wrote.
function readUnknownConfigFields(value: Record<string, unknown>): ProtectMeConfigFile {
  return Object.fromEntries(Object.entries(value).filter(([key]) => !KNOWN_CONFIG_FIELDS.has(key)));
}

// Returns the settings, undefined when absent, or the message that says what is wrong.
function validateThreatFeeds(value: unknown): ProtectMeThreatFeedsConfig | undefined | string {
  if (value === undefined) return undefined;
  if (!isPlainRecord(value)) return 'Config field "threatFeeds" must be an object when present.';

  const { enabled, refreshHours, defaultSources, sources } = value;
  if (enabled !== undefined && typeof enabled !== "boolean") return 'Config field "threatFeeds.enabled" must be true or false.';
  if (defaultSources !== undefined && typeof defaultSources !== "boolean") return 'Config field "threatFeeds.defaultSources" must be true or false.';
  if (refreshHours !== undefined && !(typeof refreshHours === "number" && Number.isFinite(refreshHours) && refreshHours >= MIN_THREAT_FEED_REFRESH_HOURS)) {
    return `Config field "threatFeeds.refreshHours" must be a number of at least ${MIN_THREAT_FEED_REFRESH_HOURS}.`;
  }
  if (sources !== undefined && !(Array.isArray(sources) && sources.every(isThreatFeedSource))) {
    return 'Config field "threatFeeds.sources" must be a list of { "name", "url" } entries with an https:// or file:// url.';
  }

  return value as ProtectMeThreatFeedsConfig;
}

function isThreatFeedSource(value: unknown): value is ProtectMeThreatFeedSource {
  if (!isPlainRecord(value)) return false;

  return typeof value.name === "string" && value.name.trim().length > 0 && typeof value.url === "string" && THREAT_FEED_URL_PATTERN.test(value.url);
}

function resolveEffectiveThreatFeeds(globalConfig: ParsedProtectMeConfig): EffectiveThreatFeedsConfig {
  const settings = globalConfig.status === "valid" ? globalConfig.config?.threatFeeds : undefined;
  const sources = [...(settings?.defaultSources === false ? [] : DEFAULT_THREAT_FEED_SOURCES), ...(settings?.sources ?? [])];

  return {
    enabled: settings?.enabled === true,
    refreshHours: settings?.refreshHours ?? DEFAULT_THREAT_FEED_REFRESH_HOURS,
    // One source per name: a later entry replaces a built-in one of the same name.
    sources: [...new Map(sources.map((feedSource) => [feedSource.name, feedSource])).values()],
  };
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function validateMode(value: unknown): ProtectMeMode | undefined | "invalid" {
  if (value === undefined) return undefined;
  if (value === "block" || value === "allow") return value;

  return "invalid";
}

function validateHostList(value: unknown): string[] | undefined | "invalid" {
  if (value === undefined) return undefined;
  if (!Array.isArray(value)) return "invalid";
  if (!value.every((entry) => typeof entry === "string")) return "invalid";

  return value;
}

function buildConfigFile(
  mode: ProtectMeMode | undefined,
  allowList: string[] | undefined,
  denyList: string[] | undefined,
  threatFeeds: ProtectMeThreatFeedsConfig | undefined,
): ProtectMeConfigFile {
  const config: ProtectMeConfigFile = {};
  if (mode) config.mode = mode;
  if (allowList) config.allowList = allowList;
  if (denyList) config.denyList = denyList;
  if (threatFeeds) config.threatFeeds = threatFeeds;

  return config;
}

function buildInvalidConfigSource(
  source: ProtectMeConfigSource,
  path: string,
  message: string,
): ParsedProtectMeConfig {
  return {
    source,
    path,
    status: "invalid",
    message,
    config: null,
  };
}

function buildIgnoredProjectConfigSource(path: string): ParsedProtectMeConfig {
  return {
    source: "project",
    path,
    status: "ignored",
    message: PROJECT_CONFIG_IGNORED_MESSAGE,
    config: null,
  };
}

function buildReadErrorConfigSource(
  source: ProtectMeConfigSource,
  path: string,
  error: unknown,
): ParsedProtectMeConfig {
  if (isNodeError(error) && error.code === "ENOENT") {
    return {
      source,
      path,
      status: "missing",
      config: null,
    };
  }

  return {
    source,
    path,
    status: "unreadable",
    message: buildReadErrorMessage(error),
    config: null,
  };
}

function isNodeError(error: unknown): error is NodeJS.ErrnoException {
  return error instanceof Error && "code" in error;
}

function buildJsonParseErrorMessage(error: unknown): string {
  const detail = error instanceof Error ? error.message : String(error);

  return `Invalid JSON: ${detail}`;
}

function buildReadErrorMessage(error: unknown): string {
  const detail = error instanceof Error ? error.message : String(error);

  return `Unable to read ProtectMe config: ${detail}`;
}

function collectConfigWarnings(configSources: ParsedProtectMeConfig[]): string[] {
  return configSources
    .filter(hasConfigWarning)
    .map((configSource) => `${configSource.source} config ${configSource.status}: ${configSource.message ?? "unknown error"}`);
}

function hasConfigWarning(configSource: ParsedProtectMeConfig): boolean {
  return configSource.status === "invalid" || configSource.status === "unreadable" || configSource.status === "ignored";
}

function hasFailClosedConfigSource(configSources: ParsedProtectMeConfig[]): boolean {
  return configSources.some(isFailClosedConfigSource);
}

function isFailClosedConfigSource(configSource: ParsedProtectMeConfig): boolean {
  return configSource.status === "invalid" || configSource.status === "unreadable";
}

function buildFailClosedEffectiveConfig(
  configSources: ParsedProtectMeConfig[],
  warnings: string[],
): EffectiveProtectMeConfig {
  const failClosedWarnings = [...warnings, buildFailClosedConfigWarning(configSources)];

  return {
    mode: DEFAULT_PROTECTME_MODE,
    allowList: [],
    // The deny entries of a source that is still valid keep applying.
    denyList: mergeDenyListEntries(configSources, failClosedWarnings),
    threatFeeds: resolveEffectiveThreatFeeds(configSources.find((configSource) => configSource.source === "global") ?? configSources[0]!),
    modeSource: "default",
    allowListSources: [],
    configSources,
    warnings: failClosedWarnings,
  };
}

function buildFailClosedConfigWarning(configSources: ParsedProtectMeConfig[]): string {
  const failedSources = configSources.filter(isFailClosedConfigSource).map(formatFailClosedSource);

  return `Effective config failed closed because ${failedSources.join(" and ")}; mode "block" and empty allowList are in use.`;
}

function formatFailClosedSource(configSource: ParsedProtectMeConfig): string {
  return `${configSource.source} config ${configSource.status}`;
}

function resolveEffectiveMode(
  globalConfig: ParsedProtectMeConfig,
  projectConfig: ParsedProtectMeConfig,
): ProtectMeMode {
  if (projectConfig.status === "valid" && projectConfig.config?.mode) return projectConfig.config.mode;
  if (globalConfig.status === "valid" && globalConfig.config?.mode) return globalConfig.config.mode;

  return DEFAULT_PROTECTME_MODE;
}

function resolveEffectiveModeSource(
  globalConfig: ParsedProtectMeConfig,
  projectConfig: ParsedProtectMeConfig,
): EffectiveProtectMeConfig["modeSource"] {
  if (projectConfig.status === "valid" && projectConfig.config?.mode) return "project";
  if (globalConfig.status === "valid" && globalConfig.config?.mode) return "global";

  return "default";
}

function mergeAllowListEntries(
  globalConfig: ParsedProtectMeConfig,
  projectConfig: ParsedProtectMeConfig,
): AllowListMergeResult {
  const defaultAllowList = normalizeAllowListEntries([...DEFAULT_PROTECTME_ALLOW_LIST]);
  const allowList: string[] = [...defaultAllowList.entries];
  const allowListSources: ProtectMeConfigSource[] = [];
  const seenEntries = new Set<string>(allowList);
  const warnings: string[] = [];

  appendAllowListEntries(globalConfig, allowList, allowListSources, seenEntries, warnings);
  appendAllowListEntries(projectConfig, allowList, allowListSources, seenEntries, warnings);

  return { allowList, allowListSources, warnings };
}

function appendAllowListEntries(
  configSource: ParsedProtectMeConfig,
  allowList: string[],
  allowListSources: ProtectMeConfigSource[],
  seenEntries: Set<string>,
  warnings: string[],
): void {
  if (configSource.status !== "valid" || !configSource.config?.allowList) return;

  const normalizedAllowList = normalizeAllowListEntries(configSource.config.allowList);
  let addedEntry = false;
  for (const entry of normalizedAllowList.entries) {
    if (seenEntries.has(entry)) continue;

    seenEntries.add(entry);
    allowList.push(entry);
    addedEntry = true;
  }

  appendAllowListWarnings(configSource.source, warnings, normalizedAllowList.warnings);
  if (addedEntry) allowListSources.push(configSource.source);
}

function mergeDenyListEntries(configSources: ParsedProtectMeConfig[], warnings: string[]): string[] {
  const denyList: string[] = [];

  for (const configSource of configSources) {
    if (configSource.status !== "valid" || !configSource.config?.denyList) continue;

    const normalizedDenyList = normalizeAllowListEntries(configSource.config.denyList);
    denyList.push(...normalizedDenyList.entries);
    for (const warning of normalizedDenyList.warnings) {
      warnings.push(`${configSource.source} denyList entry ignored (${JSON.stringify(warning.input)}): ${warning.message}`);
    }
  }

  return denyList;
}

function appendAllowListWarnings(
  source: ProtectMeConfigSource,
  warnings: string[],
  allowListWarnings: { input: string; message: string }[],
): void {
  for (const warning of allowListWarnings) {
    warnings.push(`${source} allowList entry ignored (${JSON.stringify(warning.input)}): ${warning.message}`);
  }
}

function shouldReadProjectConfig(input: ProtectMeConfigPathInput | ProtectMeConfigPaths): boolean {
  return input.projectTrusted !== false;
}

async function writeProtectMeConfigFileUnlocked(path: string, config: ProtectMeConfigFile): Promise<void> {
  const serializedConfig = `${JSON.stringify(config, null, CONFIG_JSON_INDENT)}\n`;
  const temporaryPath = buildTemporaryConfigPath(path);

  await mkdir(dirname(path), { recursive: true });
  await writeFile(temporaryPath, serializedConfig, "utf8");
  await rename(temporaryPath, path);
}

// Reads the file again on every call, so an entry another agent saved since the last load is kept.
// ponytail: no cross-process lock, two saves in the same millisecond can lose one; a lock file if that shows up
async function mutateProtectMeConfigFileUnlocked(
  source: ProtectMeConfigSource,
  path: string,
  mutation: ProtectMeConfigMutation,
): Promise<ProtectMeConfigFile> {
  const currentSource = await readProtectMeConfigSource(source, path);
  assertConfigSourceCanMutate(currentSource);

  const nextConfig = await mutation(currentSource.config ?? {});
  await writeProtectMeConfigFileUnlocked(path, nextConfig);
  if (source === "project") await ensureProjectConfigGitIgnore(path);

  return nextConfig;
}

// Keeps a saved project config out of `git add -A` with a .gitignore beside it, unless the project already tracks the config.
async function ensureProjectConfigGitIgnore(configPath: string): Promise<void> {
  const ignorePath = resolve(dirname(configPath), ".gitignore");

  try {
    if (await isTrackedByGit(configPath)) return;
    await enqueueConfigMutation(ignorePath, () => appendMissingGitIgnoreLines(ignorePath, [".gitignore", basename(configPath)]));
  } catch {
    // A failed ignore write must not undo or fail a saved config.
  }
}

async function isTrackedByGit(path: string): Promise<boolean> {
  try {
    await execFileAsync("git", ["ls-files", "--error-unmatch", "--", basename(path)], { cwd: dirname(path) });
    return true;
  } catch {
    // Untracked, outside a repository, or no git.
    return false;
  }
}

async function appendMissingGitIgnoreLines(ignorePath: string, lines: string[]): Promise<void> {
  const current = await readMissingAsEmpty(ignorePath);
  const present = new Set(current.split(/\r?\n/u).map((line) => line.trim()));
  const missing = lines.filter((line) => !present.has(line));
  if (missing.length === 0) return;

  const separator = current === "" || current.endsWith("\n") ? "" : "\n";
  await writeFile(ignorePath, `${current}${separator}${missing.join("\n")}\n`, "utf8");
}

async function readMissingAsEmpty(path: string): Promise<string> {
  try {
    return await readFile(path, "utf8");
  } catch (error) {
    if (isNodeError(error) && error.code === "ENOENT") return "";
    throw error;
  }
}

async function ensureProtectMeConfigFileUnlocked(
  source: ProtectMeConfigSource,
  path: string,
  defaultConfig: ProtectMeConfigFile,
): Promise<boolean> {
  const currentSource = await readProtectMeConfigSource(source, path);
  if (currentSource.status !== "missing") return false;

  await writeProtectMeConfigFileUnlocked(path, defaultConfig);

  return true;
}

async function enqueueConfigMutation<T>(path: string, operation: () => Promise<T>): Promise<T> {
  const previousOperation = configMutationQueues.get(path) ?? Promise.resolve();
  const nextOperation = previousOperation.then(operation, operation);
  const cleanupOperation = nextOperation.then(ignoreQueueResult, ignoreQueueResult);

  configMutationQueues.set(path, cleanupOperation);

  try {
    return await nextOperation;
  } finally {
    if (configMutationQueues.get(path) === cleanupOperation) configMutationQueues.delete(path);
  }
}

function assertConfigSourceCanMutate(configSource: ParsedProtectMeConfig): void {
  if (configSource.status !== "invalid" && configSource.status !== "unreadable") return;

  const detail = configSource.message ? `: ${configSource.message}` : "";
  throw new Error(`${configSource.source} config is ${configSource.status}${detail}`);
}

function ignoreQueueResult(): void {
  // Keep the queue chain alive after either success or failure.
}

function appendGlobalConfigInitializationWarning(
  config: ProtectMeConfigLoadResult,
  error: unknown,
): ProtectMeConfigLoadResult {
  return {
    ...config,
    effective: {
      ...config.effective,
      warnings: [...config.effective.warnings, `global config initialization failed: ${buildReadErrorMessage(error)}`],
    },
  };
}

function buildTemporaryConfigPath(path: string): string {
  temporaryConfigWriteCounter += 1;

  return `${path}.${process.pid}.${Date.now()}.${temporaryConfigWriteCounter}.tmp`;
}
