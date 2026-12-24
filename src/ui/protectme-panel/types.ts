import type {
  ProtectMeConfigFile,
  ProtectMeConfigLoadResult,
  ProtectMeConfigMutation,
  ProtectMeConfigPathInput,
  ProtectMeConfigSource,
} from "../../config/index.ts";
import type { ThreatFeedStatus } from "../../threat/feed-store.ts";

export interface ProtectMeCommandDependencies {
  getHomeDir(): string;
  getAgentDir(): string;
  loadConfig(input: ProtectMeConfigPathInput): Promise<ProtectMeConfigLoadResult>;
  readRecentBlockedHosts(logPath: string): Promise<string[]>;
  mutateProjectConfig(
    paths: Pick<ProtectMeConfigLoadResult["paths"], "projectConfigPath">,
    mutation: ProtectMeConfigMutation,
  ): Promise<ProtectMeConfigFile>;
  mutateGlobalConfig(
    paths: Pick<ProtectMeConfigLoadResult["paths"], "globalConfigPath">,
    mutation: ProtectMeConfigMutation,
  ): Promise<ProtectMeConfigFile>;
  // What the last threat feed download left on disk. Absent: the panel shows the setting without its numbers.
  readThreatFeedStatus?(config: ProtectMeConfigLoadResult): Promise<ThreatFeedStatus>;
  // Starts a threat feed download that runs beside the panel.
  refreshThreatFeeds?(config: ProtectMeConfigLoadResult): void;
}

export interface ProtectMePanelState {
  config: ProtectMeConfigLoadResult;
  recentBlockedHosts: string[];
  threatFeeds?: ThreatFeedStatus;
}

export interface ProtectMePanelTheme {
  fg(role: ProtectMeThemeRole, text: string): string;
  bold(text: string): string;
}

export interface ProtectMePanelActionUI {
  select?(title: string, options: string[]): Promise<string | undefined>;
  editor?(title: string, prefill?: string): Promise<string | undefined>;
  setStatus?(key: string, text: string | undefined): void;
  notify?(message: string, type?: "info" | "warning" | "error"): void;
}

export interface ProtectMePanelActionDependencies extends Omit<ProtectMeCommandDependencies, "getHomeDir" | "getAgentDir"> {
  cwd: string;
  homeDir: string;
  agentDir: string;
  projectTrusted?: boolean;
  ui: ProtectMePanelActionUI | null;
}

export interface ProtectMePanelSetting {
  label: string;
  value: string;
  description: string;
  kind: SettingValueKind;
  action?: ProtectMePanelAction;
}

export interface ProtectMePanelActionResult {
  status: ProtectMePanelActionStatus;
  message: string;
  nextWriteTarget?: ProtectMePanelWriteTarget;
}

export interface ProtectMePanelStatusMessage {
  text: string;
  type: "error" | "info";
}

export interface ProtectMePanelDialogOption {
  label: string;
  value: string;
}

export interface ProtectMePanelDialog {
  title: string;
  lines: string[];
  footer: string;
  input?: string;
  inputLabel?: string;
  options?: ProtectMePanelDialogOption[];
  selectedOptionIndex?: number;
}

export type ProtectMePanelWriteTarget = ProtectMeConfigSource;
export type ProtectMeThemeRole = "accent" | "dim" | "muted" | "success" | "warning";
export type ProtectMePanelAction =
  | "addEntry"
  | "chooseWriteTarget"
  | "removeEntry"
  | "showRecentBlockedHosts"
  | "toggleMode"
  | "toggleThreatFeeds";
export type ProtectMePanelActionStatus = "cancelled" | "error" | "success";
export type SettingValueKind = "action" | "count" | "mode" | "path" | "target" | "text" | "toggle";
