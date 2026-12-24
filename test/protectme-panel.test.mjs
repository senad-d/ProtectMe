import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { visibleWidth } from "@earendil-works/pi-tui";

import { DEFAULT_PROTECTME_ALLOW_LIST, mergeProtectMeConfigs } from "../src/config/index.ts";
import { extractRecentBlockedHosts, readRecentBlockedHosts } from "../src/logging/blocked-attempt-log.ts";
import { executeProtectMePanelAction } from "../src/ui/protectme-panel/actions.ts";
import { renderProtectMePanel } from "../src/ui/protectme-panel/rendering.ts";
import { handleProtectMeCommand, ProtectMePanelComponent } from "../src/ui/protectme-panel.ts";

const plainTheme = {
  fg(_role, text) {
    return text;
  },
  bold(text) {
    return text;
  },
};

const cwd = "/workspace/project";
const homeDir = "/home/user";
const agentDir = `${homeDir}/.pi/agent`;
const starterAllowListCount = DEFAULT_PROTECTME_ALLOW_LIST.length;

test("ProtectMe panel wide layout uses one framed box and displays config state", () => {
  const component = createPanelComponent();
  const lines = component.render(96);

  assert.equal(lines[0].startsWith("╭"), true);
  assert.equal(lines.some((line) => line.includes("┬")), false);
  assert.equal(lines.some((line) => line.includes("CONFIGURATION")), true);
  assert.equal(lines.some((line) => line.includes("INFO")), true);
  assert.equal(lines.some((line) => line.includes("Config path") && line.includes("/global/protectme.json")), true);
  assert.equal(lines.some((line) => line.includes("Pi project trust path") && line.includes("/project/protectme.json")), true);
  assert.equal(lines.some((line) => line.includes("Effective mode") && line.includes("block")), true);
  assert.equal(lines.some((line) => line.includes("Edit allow-list entry")), true);
  assert.equal(lines.some((line) => line.includes("Global site count") && line.includes("2")), true);
  assert.equal(lines.some((line) => line.includes("Project site count") && line.includes("1")), true);
  assert.equal(lines.some((line) => line.includes("Effective site count")), false);
  assert.equal(lines.some((line) => line.includes("api.example.com")), false);
  assertLinesFit(lines, 96);
});

test("ProtectMe panel rendering helper renders without the component state machine", () => {
  const lines = renderProtectMePanel(96, buildPanelState(), 1, "global", { text: "Saved global config.", type: "info" }, plainTheme);

  assert.equal(lines.some((line) => line.includes("Config path")), true);
  assert.equal(lines.some((line) => line.includes("Saved global config.")), true);
  assert.equal(lines.some((line) => line.includes("Edit allow-list entry") && line.includes("▶")), true);
  assertLinesFit(lines, 96);
});

test("ProtectMe panel narrow layout uses one framed pane", () => {
  const component = createPanelComponent();
  const lines = component.render(50);

  assert.equal(lines[0].startsWith("╭"), true);
  assert.equal(lines.some((line) => line.includes("┬")), false);
  assert.equal(lines.some((line) => line.includes("CONFIGURATION")), true);
  assert.equal(lines.some((line) => line.includes("Effective mode") && line.includes("block")), true);
  assertLinesFit(lines, 50);
});

test("ProtectMe panel tiny layout uses minimal no-border fallback", () => {
  const component = createPanelComponent();
  const lines = component.render(20);

  assert.deepEqual(lines.map((line) => line.trim()), ["ProtectMe", "mode block", "sites 3", "q quit"]);
  assert.equal(lines.some((line) => /[╭╮╰╯│]/u.test(line)), false);
  assertLinesFit(lines, 20);
});

test("ProtectMe panel closes with q and rerenders after selection movement", () => {
  let closed = false;
  let renderRequests = 0;
  const component = new ProtectMePanelComponent(buildPanelState(), plainTheme, () => {
    closed = true;
  }, () => {
    renderRequests += 1;
  });

  component.handleInput("\u001b[B");
  const linesAfterMove = component.render(96);
  component.handleInput("q");

  assert.equal(renderRequests, 1);
  assert.equal(linesAfterMove.some((line) => line.includes("Edit allow-list entry") && line.includes("▶")), true);
  assert.equal(closed, true);
});

test("/protectme command opens custom UI only in TUI mode", async () => {
  const context = createFakeCommandContext("tui");
  const dependencies = createFakeCommandDependencies();

  const opened = await handleProtectMeCommand(context, dependencies);

  assert.equal(opened, true);
  assert.equal(dependencies.loadCalls, 1);
  assert.equal(context.ui.customCalls.length, 1);
  assert.equal(context.ui.notifications.length, 0);
  assert.equal(context.ui.renderedLines.some((line) => line.includes("Effective mode") && line.includes("block")), true);
});

test("/protectme command displays ignored project config state for untrusted projects", async () => {
  const context = createFakeCommandContext("tui", { projectTrusted: false });
  const dependencies = createFakeCommandDependencies(buildIgnoredProjectConfigResult());

  const opened = await handleProtectMeCommand(context, dependencies);

  assert.equal(opened, true);
  assert.deepEqual(dependencies.loadInputs, [{ cwd, homeDir, agentDir, projectTrusted: false }]);
  assert.equal(context.ui.renderedLines.some((line) => line.includes("project config ignored")), true);
});

test("ProtectMe panel opens recent blocked hosts inside the same box", () => {
  const editable = createEditablePanel();

  editable.component.handleInput("\u001b[B");
  editable.component.handleInput("\u001b[B");
  editable.component.handleInput("\r");
  const lines = editable.component.render(96);

  assert.equal(lines.some((line) => line.includes("RECENT BLOCKED HOSTS")), true);
  assert.equal(lines.some((line) => line.includes("1. api.example.com")), true);
  assert.equal(lines.some((line) => line.includes("Enter/Esc back")), true);
  assertLinesFit(lines, 96);
});

test("ProtectMe panel action executor toggles mode without the component state machine", async () => {
  const editable = createEditablePanel();

  const result = await executeProtectMePanelAction("toggleMode", "project", editable.state, editable.actionDependencies);

  assert.deepEqual(result, { status: "success", message: "Saved project mode allow." });
  assert.deepEqual(editable.projectWrites.at(-1).config, { mode: "allow", allowList: ["project.example.com"] });
  assert.deepEqual(editable.ui.statusCalls.at(-1), { key: "protectme", text: siteStatus(2) });
});

test("ProtectMe panel confirms mode changes and adds project/global entries", async () => {
  const editable = createEditablePanel();

  editable.component.handleInput("\r");
  assert.equal(editable.projectWrites.length, 0);
  editable.component.handleInput("\r");
  await flushPanelActions();

  assert.equal(editable.state.config.effective.mode, "allow");
  assert.deepEqual(editable.projectWrites.at(-1).config, { mode: "allow", allowList: ["project.example.com"] });
  assert.deepEqual(editable.ui.statusCalls.at(-1), { key: "protectme", text: siteStatus(2) });

  editable.state.recentBlockedHosts = [];
  editable.component.handleInput("\u001b[B");
  editable.component.handleInput("\r");
  editable.component.handleInput("https://New.Example.com/path?q=1");
  editable.component.handleInput("\r");
  assert.equal(editable.projectWrites.length, 1);
  editable.component.handleInput("\r");
  await flushPanelActions();

  assert.deepEqual(editable.projectWrites.at(-1).config, {
    mode: "allow",
    allowList: ["project.example.com", "new.example.com"],
  });
  assert.deepEqual(editable.ui.statusCalls.at(-1), { key: "protectme", text: siteStatus(3) });

  editable.ui.editorValues.push("Global-Add.example.com");
  await executeProtectMePanelAction("addEntry", "global", editable.state, editable.actionDependencies);

  assert.deepEqual(editable.globalWrites.at(-1).config, {
    mode: "block",
    allowList: ["global.example.com", "global-add.example.com"],
  });
  assert.equal(editable.state.config.effective.allowList.length, starterAllowListCount + 4);
  assert.deepEqual(editable.ui.statusCalls.at(-1), { key: "protectme", text: siteStatus(4) });
  assert.equal(editable.component.render(96).some((line) => line.includes("Project site count") && line.includes("2")), true);
});

test("ProtectMe panel cancels in-panel edits without saving", () => {
  const editable = createEditablePanel();

  editable.component.handleInput("\r");
  editable.component.handleInput("\u001b");
  editable.component.handleInput("\u001b[B");
  editable.component.handleInput("\r");
  editable.component.handleInput("cancel.example.com");
  editable.component.handleInput("\u001b");

  assert.equal(editable.projectWrites.length, 0);
  assert.equal(editable.globalWrites.length, 0);
  assert.equal(editable.component.render(96).some((line) => line.includes("CONFIGURATION")), true);
});

test("ProtectMe panel action executor removes entries from project and global configs", async () => {
  const editable = createEditablePanel(
    buildEditableConfigResult(
      { mode: "block", allowList: ["global.example.com", "keep-global.example.com"] },
      { allowList: ["project.example.com", "keep-project.example.com"] },
    ),
  );

  editable.ui.selectChoices.push("project.example.com");
  await executeProtectMePanelAction("removeEntry", "project", editable.state, editable.actionDependencies);

  assert.deepEqual(editable.projectWrites.at(-1).config, { allowList: ["keep-project.example.com"] });

  editable.ui.selectChoices.push("global.example.com");
  await executeProtectMePanelAction("removeEntry", "global", editable.state, editable.actionDependencies);

  assert.deepEqual(editable.globalWrites.at(-1).config, { mode: "block", allowList: ["keep-global.example.com"] });
  assert.equal(editable.state.config.effective.allowList.length, starterAllowListCount + 2);
});

test("ProtectMe panel status refresh surfaces bounded warnings after successful edits", async () => {
  const editable = createEditablePanel(
    buildEditableConfigResult(
      { mode: "block", allowList: ["global.example.com", "bad host", "", "com", "co.uk"] },
      { allowList: ["project.example.com"] },
    ),
  );

  editable.state.recentBlockedHosts = [];
  editable.component.handleInput("\u001b[B");
  editable.component.handleInput("\r");
  editable.component.handleInput("new.example.com");
  editable.component.handleInput("\r");
  editable.component.handleInput("\r");
  await flushPanelActions();

  assert.deepEqual(editable.ui.statusCalls.at(-1), { key: "protectme", text: siteStatus(3) });
  assert.equal(editable.ui.notifications[0].type, "warning");
  assert.match(editable.ui.notifications[0].message, /ProtectMe config warning: global allowList entry ignored/u);
  assert.match(editable.ui.notifications[0].message, /\+1 more/u);
  assert.deepEqual(editable.ui.notifications.at(-1), { message: "Saved new.example.com to project config.", type: "info" });
});

test("ProtectMe panel write failures show errors and keep loaded config unchanged", async () => {
  const initialConfig = buildEditableConfigResult();
  const state = { config: initialConfig, recentBlockedHosts: ["api.example.com"] };
  const ui = createFakeActionUi({ editorValues: ["fail.example.com"] });
  const component = new ProtectMePanelComponent(state, plainTheme, () => {}, () => {}, {
    cwd,
    homeDir,
    agentDir,
    ui,
    async loadConfig() {
      throw new Error("load should not run after failed write");
    },
    async readRecentBlockedHosts() {
      return [];
    },
    async mutateProjectConfig() {
      throw new Error("disk full");
    },
    async mutateGlobalConfig(_paths, mutation) {
      return mutation({});
    },
  });

  state.recentBlockedHosts = [];
  component.handleInput("\u001b[B");
  component.handleInput("\r");
  component.handleInput("fail.example.com");
  component.handleInput("\r");
  component.handleInput("\r");
  await flushPanelActions();

  assert.equal(state.config, initialConfig);
  assert.deepEqual(ui.notifications, [
    {
      message: "ProtectMe config edit failed: Failed to write project config: disk full",
      type: "error",
    },
  ]);
  assert.equal(component.render(96).some((line) => line.includes("Failed to write project config")), true);
});

test("ProtectMe panel can save global config while project config is ignored", async () => {
  const editable = createEditablePanel(buildIgnoredProjectConfigResult());

  editable.state.recentBlockedHosts = [];
  editable.component.handleInput("\u001b[B");
  editable.component.handleInput("\r");
  editable.component.handleInput("ignored-global.example.com");
  editable.component.handleInput("\r");
  editable.component.handleInput("\u001b[B");
  editable.component.handleInput("\r");
  await flushPanelActions();

  assert.equal(editable.projectWrites.length, 0);
  assert.deepEqual(editable.globalWrites.at(-1).config, { mode: "block", allowList: ["ignored-global.example.com"] });
  assert.deepEqual(editable.ui.notifications.at(-1), { message: "Saved ignored-global.example.com to global config.", type: "info" });
});

test("/protectme command explains TUI requirement outside TUI mode", async () => {
  const context = createFakeCommandContext("rpc");
  const dependencies = createFakeCommandDependencies();

  const opened = await handleProtectMeCommand(context, dependencies);

  assert.equal(opened, false);
  assert.equal(dependencies.loadCalls, 0);
  assert.equal(context.ui.customCalls.length, 0);
  assert.deepEqual(context.ui.notifications, [{ message: "/protectme requires Pi TUI mode.", type: "warning" }]);
});

test("recent blocked hosts are read from newest unique JSONL entries", async () => {
  const tmpRoot = await mkdtemp(join(tmpdir(), "protectme-panel-log-"));
  const logPath = join(tmpRoot, "protectme_log.jsonl");

  try {
    await writeFile(
      logPath,
      [
        JSON.stringify({ host: "old.example.com" }),
        "not-json",
        JSON.stringify({ host: "api.example.com" }),
        JSON.stringify({ host: "old.example.com" }),
        JSON.stringify({ host: "latest.example.com" }),
      ].join("\n"),
      "utf8",
    );

    assert.deepEqual(await readRecentBlockedHosts(logPath, 3), ["latest.example.com", "old.example.com", "api.example.com"]);
  } finally {
    await rm(tmpRoot, { recursive: true, force: true });
  }
});

test("recent blocked host extraction ignores malformed and hostless lines", () => {
  const hosts = extractRecentBlockedHosts(
    ["{}", JSON.stringify({ host: "first.example.com" }), "{", JSON.stringify({ host: "second.example.com" })].join("\n"),
    5,
  );

  assert.deepEqual(hosts, ["second.example.com", "first.example.com"]);
});

test("ProtectMe panel shows threat feeds off by default and on with what is on disk", () => {
  const off = createPanelComponent().render(96);
  assert.equal(off.some((line) => line.includes("Threat feeds") && line.includes("OFF")), true);

  const state = buildPanelState();
  state.config.effective.threatFeeds = { enabled: true, refreshHours: 24, sources: [{ name: "feed", url: "https://feeds.example/list" }] };
  state.threatFeeds = {
    enabled: true,
    updatedAt: "2026-12-24T10:08:49.226Z",
    entryCount: 127615,
    stale: false,
    sources: [{ name: "feed", host: "feeds.example", entryCount: 127615, fetchedAt: "2026-12-24T10:08:49.226Z" }, { name: "other", host: "x", entryCount: 0, fetchedAt: null, error: "HTTP 410" }],
  };
  const on = renderProtectMePanel(120, state, 3, "project", undefined, plainTheme);

  assert.equal(on.some((line) => line.includes("Threat feeds") && line.includes("ON") && line.includes("▶")), true);
  assert.equal(on.some((line) => line.includes("127615 known bad hosts • updated 2026-12-24 10:08 UTC • 1 source failed")), true);
  assertLinesFit(on, 120);

  state.threatFeeds = { enabled: true, updatedAt: null, entryCount: 0, stale: true, sources: [] };
  assert.equal(renderProtectMePanel(120, state, 3, "project", undefined, plainTheme).some((line) => line.includes("No list on disk yet")), true);
});

test("ProtectMe panel turns threat feeds on in the global config after a confirmation and starts a download", async () => {
  const editable = createEditablePanel();
  const refreshed = [];
  editable.actionDependencies.refreshThreatFeeds = (config) => refreshed.push(config.effective.threatFeeds.enabled);
  editable.actionDependencies.readThreatFeedStatus = async () => ({ enabled: true, updatedAt: null, entryCount: 0, stale: true, sources: [] });

  for (let index = 0; index < 3; index += 1) editable.component.handleInput("\u001b[B");
  editable.component.handleInput("\r");
  const dialog = editable.component.render(120);
  assert.equal(dialog.some((line) => line.includes("TURN THREAT FEEDS ON")), true);
  assert.equal(dialog.some((line) => line.includes("Lists: spamhaus-drop, spamhaus-drop-v6, feodo-tracker, urlhaus-online, hagezi-tif-mini")), true);
  assert.equal(editable.globalWrites.length, 0);
  assertLinesFit(dialog, 120);

  editable.component.handleInput("\r");
  await flushPanelActions();

  assert.deepEqual(editable.globalWrites.at(-1).config, { mode: "block", allowList: ["global.example.com"], threatFeeds: { enabled: true } });
  assert.equal(editable.projectWrites.length, 0);
  assert.deepEqual(refreshed, [true]);
  assert.equal(editable.state.config.effective.threatFeeds.enabled, true);
  assert.deepEqual(editable.state.threatFeeds, { enabled: true, updatedAt: null, entryCount: 0, stale: true, sources: [] });

  const result = await executeProtectMePanelAction("toggleThreatFeeds", "project", editable.state, editable.actionDependencies);
  assert.deepEqual(result, { status: "success", message: "Threat feeds off." });
  assert.deepEqual(editable.globalWrites.at(-1).config.threatFeeds, { enabled: false });
  assert.deepEqual(refreshed, [true]);
});

test("ProtectMe panel leaves threat feeds unchanged when the confirmation is cancelled", async () => {
  const editable = createEditablePanel();

  for (let index = 0; index < 3; index += 1) editable.component.handleInput("\u001b[B");
  editable.component.handleInput("\r");
  editable.component.handleInput("\u001b[B");
  editable.component.handleInput("\r");
  await flushPanelActions();

  assert.equal(editable.globalWrites.length, 0);
  assert.equal(editable.component.render(96).some((line) => line.includes("Threat feeds unchanged.")), true);
});

function createPanelComponent() {
  return new ProtectMePanelComponent(buildPanelState(), plainTheme, () => {}, () => {});
}

function createEditablePanel(config = buildEditableConfigResult()) {
  let currentConfig = config;
  const state = {
    config: currentConfig,
    recentBlockedHosts: ["api.example.com"],
  };
  const ui = createFakeActionUi();
  const projectWrites = [];
  const globalWrites = [];
  const actionDependencies = {
    cwd,
    homeDir,
    agentDir,
    ui,
    async loadConfig(input) {
      assert.deepEqual(input, { cwd, homeDir, agentDir });
      return currentConfig;
    },
    async readRecentBlockedHosts(logPath) {
      assert.equal(logPath, `${cwd}/.pi/agent/protectme_log.jsonl`);
      return state.recentBlockedHosts;
    },
    async mutateProjectConfig(paths, mutation) {
      const configFile = await mutation(currentConfig.projectConfig.config ?? {});
      projectWrites.push({ paths, config: configFile });
      currentConfig = buildEditableConfigResult(currentConfig.globalConfig.config, configFile);
      return configFile;
    },
    async mutateGlobalConfig(paths, mutation) {
      const configFile = await mutation(currentConfig.globalConfig.config ?? {});
      globalWrites.push({ paths, config: configFile });
      currentConfig = buildEditableConfigResult(configFile, currentConfig.projectConfig.config);
      return configFile;
    },
  };
  const component = new ProtectMePanelComponent(state, plainTheme, () => {}, () => {}, actionDependencies);

  return {
    actionDependencies,
    component,
    globalWrites,
    projectWrites,
    state,
    ui,
  };
}

function createFakeActionUi(options = {}) {
  const selectChoices = [...(options.selectChoices ?? [])];
  const editorValues = [...(options.editorValues ?? [])];
  const selectCalls = [];
  const editorCalls = [];
  const notifications = [];
  const statusCalls = [];

  return {
    editorCalls,
    editorValues,
    notifications,
    selectCalls,
    selectChoices,
    statusCalls,
    async select(title, choices) {
      selectCalls.push({ title, options: choices });
      return selectChoices.shift();
    },
    async editor(title, prefill) {
      editorCalls.push({ title, prefill });
      return editorValues.shift();
    },
    setStatus(key, text) {
      statusCalls.push({ key, text });
    },
    notify(message, type) {
      notifications.push({ message, type });
    },
  };
}

function buildEditableConfigResult(globalConfigFile = { mode: "block", allowList: ["global.example.com"] }, projectConfigFile = { allowList: ["project.example.com"] }) {
  const globalConfig = buildParsedConfigSource("global", `${agentDir}/protectme.json`, globalConfigFile);
  const projectConfig = buildParsedConfigSource("project", `${cwd}/.pi/protectme.json`, projectConfigFile);

  return buildConfigResultFromSources(globalConfig, projectConfig);
}

function buildIgnoredProjectConfigResult() {
  const globalConfig = buildParsedConfigSource("global", `${agentDir}/protectme.json`, { mode: "block" });
  const projectConfig = {
    source: "project",
    path: `${cwd}/.pi/protectme.json`,
    status: "ignored",
    message: "Project config was not read because the current project is not trusted.",
    config: null,
  };

  return buildConfigResultFromSources(globalConfig, projectConfig);
}

function buildConfigResultFromSources(globalConfig, projectConfig) {
  return {
    paths: {
      cwd,
      homeDir,
      agentDir,
      globalConfigPath: `${agentDir}/protectme.json`,
      projectConfigPath: `${cwd}/.pi/protectme.json`,
      blockedAttemptLogPath: `${cwd}/.pi/agent/protectme_log.jsonl`,
    },
    globalConfig,
    projectConfig,
    effective: mergeProtectMeConfigs(globalConfig, projectConfig),
  };
}

function buildParsedConfigSource(source, path, config) {
  return {
    source,
    path,
    status: config ? "valid" : "missing",
    config,
  };
}

function siteStatus() {
  return "🌐";
}

async function flushPanelActions() {
  for (let index = 0; index < 20; index += 1) await Promise.resolve();
}

function buildPanelState() {
  return {
    config: buildConfigResult(),
    recentBlockedHosts: ["api.example.com", "docs.example.com"],
  };
}

function buildConfigResult() {
  const globalConfig = {
    source: "global",
    path: "/global/protectme.json",
    status: "valid",
    config: { mode: "block", allowList: ["example.com", "api.example.com"] },
  };
  const projectConfig = {
    source: "project",
    path: "/project/protectme.json",
    status: "valid",
    config: { allowList: ["project.example.com"] },
  };

  return {
    paths: {
      cwd,
      homeDir,
      agentDir,
      globalConfigPath: "/global/protectme.json",
      projectConfigPath: "/project/protectme.json",
      blockedAttemptLogPath: "/project/protectme_log.jsonl",
    },
    globalConfig,
    projectConfig,
    effective: {
      mode: "block",
      allowList: ["example.com", "api.example.com", "project.example.com"],
      modeSource: "global",
      allowListSources: ["global", "project"],
      configSources: [globalConfig, projectConfig],
      warnings: [],
    },
  };
}

function buildExpectedConfigLoadInput(input) {
  if (input.projectTrusted === false) return { cwd, homeDir, agentDir, projectTrusted: false };

  return { cwd, homeDir, agentDir };
}

function createFakeCommandContext(mode, options = {}) {
  const ui = {
    customCalls: [],
    notifications: [],
    renderedLines: [],
    async custom(factory) {
      this.customCalls.push(factory);
      const component = factory(
        { requestRender() {} },
        plainTheme,
        {},
        () => {},
      );
      this.renderedLines = component.render(140);
    },
    notify(message, type) {
      this.notifications.push({ message, type });
    },
  };

  const context = {
    cwd,
    mode,
    hasUI: true,
    ui,
  };

  if ("projectTrusted" in options) context.isProjectTrusted = () => options.projectTrusted;

  return context;
}

function createFakeCommandDependencies(config = buildConfigResult()) {
  const loadInputs = [];
  let loadCalls = 0;

  return {
    loadInputs,
    get loadCalls() {
      return loadCalls;
    },
    getHomeDir() {
      return homeDir;
    },
    getAgentDir() {
      return agentDir;
    },
    async loadConfig(input) {
      loadCalls += 1;
      loadInputs.push(input);
      assert.deepEqual(input, buildExpectedConfigLoadInput(input));
      return config;
    },
    async readRecentBlockedHosts(logPath) {
      assert.equal(logPath, config.paths.blockedAttemptLogPath);
      return ["api.example.com"];
    },
    async mutateProjectConfig(_paths, mutation) {
      return mutation({});
    },
    async mutateGlobalConfig(_paths, mutation) {
      return mutation({});
    },
  };
}

function assertLinesFit(lines, width) {
  for (const line of lines) assert.equal(visibleWidth(line) <= width, true, line);
}
