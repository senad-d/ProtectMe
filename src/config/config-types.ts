export const PROTECTME_MODES = ["block", "allow"] as const;
export const PROTECTME_CONFIG_SOURCES = ["global", "project"] as const;
export const PROTECTME_CONFIG_STATUSES = ["missing", "valid", "invalid", "unreadable", "ignored"] as const;
export const DEFAULT_PROTECTME_MODE: ProtectMeMode = "block";
export const DEFAULT_THREAT_FEED_REFRESH_HOURS = 24;
// Checked against live downloads on 2026-12-24. Each list has its own terms of use: see the README.
export const DEFAULT_THREAT_FEED_SOURCES: readonly ProtectMeThreatFeedSource[] = [
  { name: "spamhaus-drop", url: "https://www.spamhaus.org/drop/drop.txt" },
  { name: "spamhaus-drop-v6", url: "https://www.spamhaus.org/drop/dropv6.txt" },
  { name: "feodo-tracker", url: "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt" },
  { name: "urlhaus-online", url: "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts-online.txt" },
  { name: "hagezi-tif-mini", url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt" },
];
export const DEFAULT_PROTECTME_ALLOW_LIST = [
  "localhost",
  "127.0.0.1",
  "::1",
  "pi.dev",
  "github.com",
  "npmjs.com",
  "registry.npmjs.org",
  "nodejs.org",
] as const;

export type ProtectMeMode = (typeof PROTECTME_MODES)[number];
export type ProtectMeConfigSource = (typeof PROTECTME_CONFIG_SOURCES)[number];
export type ProtectMeConfigStatus = (typeof PROTECTME_CONFIG_STATUSES)[number];
export type ProtectMeModeSource = ProtectMeConfigSource | "default";

export interface ProtectMeConfig {
  mode: ProtectMeMode;
  allowList: string[];
}

// A list of known bad hosts that ProtectMe downloads and refuses.
export interface ProtectMeThreatFeedSource {
  name: string;
  // An "https://" address, or a "file://" address of a list another program keeps up to date.
  url: string;
}

// Read from the global config only: a project must not choose where ProtectMe fetches from.
export interface ProtectMeThreatFeedsConfig {
  enabled?: boolean;
  refreshHours?: number;
  // False leaves the built-in sources out, so only "sources" are used.
  defaultSources?: boolean;
  sources?: ProtectMeThreatFeedSource[];
}

export interface EffectiveThreatFeedsConfig {
  enabled: boolean;
  refreshHours: number;
  sources: ProtectMeThreatFeedSource[];
}

export interface ProtectMeConfigFile {
  mode?: ProtectMeMode;
  allowList?: string[];
  denyList?: string[];
  threatFeeds?: ProtectMeThreatFeedsConfig;
}

export interface ProtectMeConfigSourceMetadata {
  source: ProtectMeConfigSource;
  path: string;
  status: ProtectMeConfigStatus;
  message?: string;
}

export interface ParsedProtectMeConfig extends ProtectMeConfigSourceMetadata {
  config: ProtectMeConfigFile | null;
}

export interface EffectiveProtectMeConfig extends ProtectMeConfig {
  denyList: string[];
  // Absent in a result built by a host or a test: threat feeds are off then.
  threatFeeds?: EffectiveThreatFeedsConfig;
  modeSource: ProtectMeModeSource;
  allowListSources: ProtectMeConfigSource[];
  configSources: ParsedProtectMeConfig[];
  warnings: string[];
}

export interface ProtectMeConfigPathSummary {
  cwd?: string;
  homeDir?: string;
  agentDir?: string;
  globalConfigPath: string;
  projectConfigPath: string;
  blockedAttemptLogPath: string;
}

export interface ProtectMeConfigLoadResult {
  paths: ProtectMeConfigPathSummary;
  globalConfig: ParsedProtectMeConfig;
  projectConfig: ParsedProtectMeConfig;
  effective: EffectiveProtectMeConfig;
}

export function createDefaultProtectMeConfig(): ProtectMeConfig {
  return {
    mode: DEFAULT_PROTECTME_MODE,
    allowList: [...DEFAULT_PROTECTME_ALLOW_LIST],
  };
}
