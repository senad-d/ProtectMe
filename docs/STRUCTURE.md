# ProtectMe Structure Guide

ProtectMe is a Pi extension package for network and website access guardrails. The current implementation includes config parsing/merging/write-back, automatic missing global-config initialization, host normalization and allow matching, supported bash and PowerShell request extraction, protection of its own files, optional threat feeds, blocked-attempt logging, session lifecycle status/warnings, first-attempt blocking, repeated-attempt prompts with project/global save-target confirmation, allow-mode bypass behavior, and a one-box `/protectme` TUI configuration panel with in-panel confirmation flows.

## Current implementation layout

```text
src/
├── config/
│   ├── config-defaults.ts        # missing-config default effective policy helpers
│   ├── config-loader.ts          # JSON parsing, validation, merge, normalization, and write-back helpers
│   ├── config-paths.ts           # deterministic global/project/log path helpers
│   ├── config-types.ts           # user config, parsed metadata, and effective config types
│   └── index.ts                  # config barrel exports and registration hook
├── events/
│   ├── network-guard.ts          # lifecycle status/warnings, attempt and session state, blocking, the approval prompt, herdr:blocked events, and config writes
│   └── protectme-session-status.ts # status bar text and config warning notifications
├── logging/
│   └── blocked-attempt-log.ts    # blocked-attempt JSONL helpers and registration hook
├── policy/
│   ├── bash-url-extractor.ts     # supported bash request CLI segmentation and URL extraction
│   ├── block-message.ts          # consistent ProtectMe block reason and agent guidance text
│   ├── generic-destination-scan.ts # destinations in any command: URLs, addresses, networking tools, proxies, socket devices
│   ├── host-matcher.ts           # allow-list and deny-list normalization and host matching helpers
│   ├── host-normalization.ts     # host/URL cleanup, validation, and warning metadata
│   ├── ip-ranges.ts              # address parsing, "address/prefix" ranges, and the non-public ranges
│   ├── powershell-scan.ts        # statements of a powershell tool command: web cmdlets, runners, and programs handed to the bash rules
│   ├── prompt-suggestion.ts      # the entry a prompt choice saves: the registrable domain of a host
│   ├── protected-files.ts        # finds a ProtectMe file or a curl/wget startup file in a tool input or command
│   ├── read-only-request.ts      # the allow list of options that keep a curl or wget request read-only
│   ├── tool-call-requests.ts     # picks the bash or the powershell reading for a tool call
│   └── index.ts                  # policy barrel exports and registration hook
├── threat/
│   ├── feed-parser.ts            # reads blocklist text and matches a host against the loaded feeds
│   └── feed-store.ts             # downloads feeds, writes and reads the cache, one refresh at a time
├── ui/
│   ├── protectme-panel.ts        # /protectme command registration and command-mode gating
│   └── protectme-panel/
│       ├── actions.ts            # TUI action orchestration and config-write refresh behavior
│       ├── component.ts          # keyboard routing, in-panel dialogs, panel state, and render caching
│       ├── rendering.ts          # pure one-box layout, dialog rows, settings rows, and text fitting
│       └── types.ts              # shared TUI panel contracts
├── constants.ts                  # shared names, command name, status key, config/log paths
└── extension.ts                  # composition root that calls register* hooks only
```

## Runtime responsibilities

- `extension.ts` imports feature modules and calls `register*` functions only.
- `events/network-guard.ts` registers `session_start`, `session_shutdown`, `tool_call`, and `user_bash` behavior. A tool call is checked in this order: a protected file, the deny list, the threat feeds, mode `allow`, the allow list.
- `threat/feed-store.ts` downloads only from `session_start` or the `/protectme` switch, never from the extension factory, and `session_shutdown` ends a download in flight. It starts no timer.
- `ui/protectme-panel.ts` registers `/protectme` and loads config/log summaries before opening the TUI component.
- `ui/protectme-panel/` keeps keyboard routing, action execution, and pure rendering in separately testable modules.
- `logging/blocked-attempt-log.ts` owns JSONL entry construction, redaction/truncation, directory creation, and appending blocked attempts and prompt choices.
- `config/` owns config schema validation, path resolution, load/merge semantics, normalization, and safe write-back.
- `policy/` owns pure request detection, host normalization, matching, protected-file detection, and clean prompt suggestions.
- `threat/` owns threat feed parsing, matching, download, and the cache files.

## Config and local state paths

```text
~/.pi/agent/protectme.json       # global config
.pi/protectme.json               # project config
.pi/agent/protectme_log.jsonl    # project blocked-attempt log
$PROTECTME_SESSION_CONFIG        # optional session allow and deny lists, same JSON shape without mode
~/.pi/agent/protectme-threat-feeds.json       # downloaded threat feed entries, when feeds are on
~/.pi/agent/protectme-threat-feeds.meta.json  # what the last download got from each source
```

The implemented config schema is:

```json
{
  "mode": "block",
  "allowList": ["example.com", "172.16.0.0/12"],
  "denyList": ["tracker.example"],
  "threatFeeds": { "enabled": false, "refreshHours": 24, "defaultSources": true, "sources": [] }
}
```

`denyList` entries of the global and the trusted project config are joined. A deny entry wins over an allow entry and over mode `allow`, and a denied host is refused with no prompt. `threatFeeds` is read from the global config only. A field the schema does not know is kept on save. Hosts allowed or denied "for session" in the approval prompt live in memory in `events/network-guard.ts`, or in the file named by `PROTECTME_SESSION_CONFIG`, which is read on every request.

Built-in starter entries load first, then global allow-list entries, then trusted project entries. Project mode overrides global mode when present. Runtime loading creates a missing global config with `mode: "block"` and the starter allow list (`localhost`, `127.0.0.1`, `::1`, `pi.dev`, `github.com`, `npmjs.com`, `registry.npmjs.org`, and `nodejs.org`); missing project config still defaults through the built-in starter policy. Invalid or unreadable config fails closed with an empty effective allow list and emits warnings.

## Module ownership

- `config/` owns JSON schema handling for `mode`, `allowList`, `denyList` and `threatFeeds`.
- `policy/` owns pure helpers for request detection, host matching and protected-file detection. It reads no file and opens no connection.
- `threat/` owns everything that reads a feed: `feed-parser.ts` is pure, `feed-store.ts` holds the only network call of the package.
- `events/` owns Pi runtime wiring and must stay thin.
- `logging/` owns `.pi/agent/protectme_log.jsonl` writes.
- `ui/` owns the `/protectme` panel and must follow `docs/configuration-tui-design-standard.md`.
- `extension.ts` must stay small and must not contain parsing, matching, logging, or TUI logic.

## Pi extension conventions

- Do not start long-lived processes, file watchers, timers, sockets, or background jobs in the extension factory.
- A network call belongs in `threat/feed-store.ts` only, behind `threatFeeds.enabled` and the `PI_OFFLINE` check.
- Start session-scoped resources from `session_start`, a command, or a tool, then clean them up in `session_shutdown`.
- ProtectMe v1 does not register custom agent tools.
- If future custom tools are added, define TypeBox schemas, descriptions, `promptSnippet`, and tool-named `promptGuidelines`.
- Use `StringEnum` from `@earendil-works/pi-ai` for string enum schemas when enum fields are needed.
- If a future custom tool mutates files, use Pi file mutation queue helpers and resolve paths safely.
- Keep Pi core packages in `peerDependencies` with `"*"`.
- Put non-Pi runtime libraries in `dependencies` and development tooling in `devDependencies`.

## Validation expectations

Keep these checks passing:

```bash
npm run typecheck
npm run test
npm run check:pack
npm run validate
pi --no-extensions -e .
```
