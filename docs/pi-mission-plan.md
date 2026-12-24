# pi-mission plan for ProtectMe 0.4.0

What pi-mission has to change to use ProtectMe 0.4.0, and what it can gain from it. Nothing here is implemented in pi-mission yet. File paths are relative to the pi-mission repository and were checked against its `fable-implementation` branch on 2026-12-24.

This file is not part of the npm package.

## What changed in ProtectMe that pi-mission meets

| Change in 0.4.0 | Effect in pi-mission |
| --- | --- |
| New `threatFeeds` field in the global config | The Settings save drops it today (M2). |
| ProtectMe never downloads when `PI_OFFLINE` is set | Every agent starts with `--offline`, so no agent refreshes the feeds (M5). |
| `denyList` and threat feeds apply in `mode: "allow"` | The mode help text is wrong (M4). |
| New refusals: `listed by threat feed`, `only the user changes it` | The conduct text does not name them (M3). |
| Read-only means an allow list of options | Researcher sessions get more prompts, and the docs describe the old rule (M12, M13). |
| `allowList` and `denyList` take address ranges | The Docker gateway preset can become one entry (M9). |
| New log outcome `threat_listed` | Logs show it as `blocked` (M8). |
| A shell command that names the directory of a protected file is refused | An agent command that names the directory of `guard-session.json` as a target is refused (M16). |

Unchanged on purpose, so pi-mission keeps working without a code change:

- The first-block sentence `ProtectMe blocked network request to <host>. mode: "block" ...`, which `src/runtime/session-scan.ts` matches.
- The prompt reason `This (read-only )network request (that sends data )goes to hosts that are not on the allow list: ...`, which `src/api/shared/guard.ts` matches.
- The `herdr:blocked` and `protectme:ready` events and the eight choice labels.
- `PROTECTME_SESSION_CONFIG` and `PROTECTME_SESSION_READS`.

## Must change before the version pin moves

### M1 Move the pin to 0.4.0

- `src/extensions/install.ts`: `TRUSTED_EXTENSIONS.protectme`.
- `infra/docker/Dockerfile`: `PI_PACKAGES`.
- `infra/aws/variables.tf`: the package list.
- `tests/extensions/install.test.ts` keeps the three in step.
- `development_docs/pi-documentation/pi-custom-extensions/protectme.md` describes 0.2.1 and says other network clients are not inspected. Rewrite it from the ProtectMe README.
- `docs/troubleshooting.md` names ProtectMe 0.3.0 as the first version that reports its start. Leave that line.

### M2 Keep fields Mission does not know when it writes `protectme.json`

`src/api/protectme.ts` rebuilds the file from `mode`, `allowList` and `denyList` in three places:

- `validateProtectMe` returns only those three fields.
- The `PUT /api/projects/:id/config/protectme` handler writes `{ denyList: old.denyList, ...sent }`.
- `seedResearchHosts` writes `{ ...config, allowList }` from a validated config.

A save from Settings, or the research host seeding, deletes `threatFeeds` and switches the feeds off without a word.

Change: read the raw JSON object, replace only the fields Mission edits, and write the rest back as it was. ProtectMe 0.4.0 does the same in its own saves.

Test: write a global file with `threatFeeds` and an unknown field, run the PUT handler and `seedResearchHosts`, and compare the two fields before and after.

### M3 Name the final refusals in the conduct text

`src/runtime/launch-spec.ts`, `SHELL_CONDUCT`:

- The line about ProtectMe's first block quotes `"Do not retry blindly"`. ProtectMe does not say that. Quote what it says: `repeat the same request once`.
- Add the refusals that are final on the first try. Both texts hold `Do not retry`:
  - `ProtectMe denied network request to <host>: the host is listed by threat feed "<name>".`
  - `ProtectMe blocked this call: <path> names <file>, and only the user changes it.`
- An agent that needs a listed host hands off `needs_attention` with the refusal quoted. It never edits `.pi/protectme.json`, the session file, `.curlrc`, `.wgetrc` or `.netrc`.

This is a prompt change, so it needs a real-model step, not a scripted scenario.

### M4 Correct what mode `allow` means

`docs/configuration.md` and the mode control in `web/app/views/Policies.tsx`: mode `allow` lets unlisted hosts through. Denied hosts and hosts on a threat feed stay refused.

## Threat feeds in pi-mission

### M5 Refresh the feeds from the Mission service

Agents run with `--offline`, so ProtectMe in an agent only reads the cache in `~/.pi/agent/protectme-threat-feeds.json`. The Mission service is the one process that is online and long-lived.

Change: at service start and once a day, call ProtectMe's own refresh. `src/api/settings-models.ts` already loads GuardMe's schema from its installed path with `jiti`. Do the same:

```ts
const store = await jiti.import<typeof import("@senad-d/protectme/src/threat/feed-store.ts")>(
	join(installedPath, "src", "threat", "feed-store.ts"),
);
const config = await jiti.import<typeof import("@senad-d/protectme/src/config/index.ts")>(
	join(installedPath, "src", "config", "index.ts"),
);
const loaded = await config.loadProtectMeConfig({ cwd: stateDir, agentDir });
await store.getDefaultThreatFeedService().refreshIfStale(loaded.effective.threatFeeds, agentDir);
```

- `installedPath` is the ProtectMe entry of `extensions.json` (`src/extensions/install.ts`).
- `refreshIfStale` does nothing when the feeds are off or the cache is fresh, takes a lock file so two processes never download at once, and keeps a failed source's last good entries.
- The Mission service must not have `PI_OFFLINE` set.
- The container needs outbound HTTPS to `www.spamhaus.org`, `feodotracker.abuse.ch`, `malware-filter.gitlab.io` and `raw.githubusercontent.com`.

Test: a unit test with a `file://` source and a temporary agent directory, as `test/threat-feeds.test.mjs` in ProtectMe does.

### M6 Decide whether Mission turns the feeds on

ProtectMe ships with the feeds off. Recommended for Mission: turn them on once, the way `seedResearchHosts` adds hosts once, and record it in `protectme-seeded.json` so a user who turns them off keeps them off.

Reason: the researcher reads from hosts nobody listed ahead (`research_network`), and `ask` mode ends in "Allow all read-only requests for this session". A feed is the only check left on those requests.

### M7 Show and switch the feeds in Settings

- `src/api/protectme.ts`, `ProtectMeView`: add `threatFeeds` with `enabled`, and the content of `protectme-threat-feeds.meta.json` (`updatedAt`, and per source `name`, `host`, `entryCount`, `fetchedAt`, `error`).
- `web/app/views/Policies.tsx`: a switch, the entry count, the time of the last download, and failed sources. A "Refresh now" button calls the M5 refresh with `force`.
- A source address can hold a personal key. Show `host`, never `url`.

### M8 Show the new outcome in Logs and in the blocked list

- `src/api/logs.ts`, `protectmeOutcome`: map `threat_listed` to `threat feed` and `denied` to `denied`. Today both read `blocked`.
- `blockedByHost` in `src/api/protectme.ts` offers every blocked host for the allow list. For a `threat_listed` record, say that the host is on a threat feed before it is added. Adding exactly that host is the override.

## Host rules

### M9 Use address ranges for the Docker networks

`INTERNAL_HOSTS` in `src/api/protectme.ts` lists `172.17.0.1` and `172.18.0.1` because ProtectMe had no ranges. Compose networks get other addresses, such as `172.19.0.1`.

- Replace the two addresses with `172.16.0.0/12`.
- `hostOf`, the `HOST` pattern and `validateHosts` reject a `/`. Accept `address/prefix`.
- `coveredBy` must match an address against a range, or call ProtectMe's matcher (M10).
- `web/app/views/Policies.tsx`: the tooltip says ProtectMe has no address ranges.

### M10 Stop copying ProtectMe's rules

`src/api/protectme.ts` holds its own copy of the starter list (`PROTECTME_DEFAULTS`), of the subdomain match (`coveredBy`), and of host cleanup (`hostOf`). ProtectMe 0.4.0 changed all three areas: address ranges, exact entries for hosts such as `s3.amazonaws.com`, one spelling per IPv6 address.

Change: import `DEFAULT_PROTECTME_ALLOW_LIST`, `matchAllowedHost` and `normalizeConfigAllowListEntry` from the installed package with `jiti`, as in M5. If a copy stays, add a test that compares it with the package for a list of hosts.

### M11 Pin the sentences Mission parses

`PROTECTME_BLOCK` in `src/runtime/session-scan.ts`, and `ROUTINE` and `sendsData` in `src/api/shared/guard.ts`, match ProtectMe's wording. A reworded sentence would break the retry nudge and the attention card without a failing test.

Change: a Mission test that builds the sentences with ProtectMe's `buildProtectMeBlockReason` and its prompt reason, loaded with `jiti`, and runs Mission's patterns on them.

## Researcher

### M12 Update the `research_network` docs

`docs/configuration.md` says read-only means `curl` or `wget` with no body, form, upload or method option. In 0.4.0 it means: every option is on a list of harmless ones, and neither the URL nor a sent value holds a shell variable or command substitution. `curl -H @file`, `-b`, `-n`, `-u`, `-x`, and `curl "https://host/?k=$VAR"` take the per-host prompt in both `ask` and `open`.

### M13 Tell the researcher how to stay read-only

`agents/researcher.md`: write each URL in full, without shell variables, and fetch with plain options (`-s`, `-L`, `-o`, `--max-time`, a literal `-H`). A page opened with `agent-browser open` is checked per host and is never a read-only request.

This is a prompt change and needs a real-model step.

## A gap on Mission's side

### M14 Redact the command Mission stores for a dialog

`src/bridge/index.ts` keeps `lastCall`, the raw command up to 2,000 characters, and writes it into the dialog marker as `call`. `src/runtime/herdr/agent-status.ts` puts `marker.call` into the question when the dialog has no guard card. Questions go to the attention pane and to notifications such as Slack.

ProtectMe redacts the command it puts into `guard.command`. Mission's own copy is not redacted.

Change: drop `call` when the event has a `guard` with a `command`, and redact it otherwise. ProtectMe's `redactSensitiveLogText` can be loaded with `jiti`.

### M16 Check the directory that holds `guard-session.json`

ProtectMe 0.4.0 refuses an agent shell command that names the directory of a protected file in a command that can change files: `rm -rf <dir>`, `mv <dir> x`, `cp file <dir>/`. A file inside the directory is not affected when the command names the file, and `cd`, `ls`, and `mkdir -p` are not refused. The session file sits in `guardSessionDir` (`src/runtime/launch-spec.ts`), next to `guard-session.yaml`.

- Check which directory that is for a normal run and for a repair run (`src/controller/repair.ts`).
- If an agent copies or moves files into that directory by naming the directory, move the two guard files to a directory of their own, such as `<dir>/guard/`.
- Done when a live run shows an agent writing its usual files with no "only the user changes it" refusal.

## Optional

### M15 Hosts for objectives without a user

A background or headless objective has no UI, so an unlisted host is a dead end: ProtectMe says "This session has no UI to ask the user". If a plan names the hosts a step needs, Mission could write them to the objective's `guard-session.json` after the user approved the plan. ProtectMe reads that file on every request.

## Nothing to do

- ProtectMe now refuses agent changes to its own files. GuardMe's `**/.pi/**` read-only rule covers the same files in Mission. Mission's own writes (`src/api/protectme.ts`, `src/api/bench-copy.ts`) do not go through agent tools and are not affected.
- The `powershell` tool is now inspected. Mission grants it to no agent.
- Nested tool calls from `mission_tool` reach ProtectMe as `bash` calls with `parentToolCallId`. They were and are inspected.

## Order of work

1. M2 and M16, then M1. The pin must not move before Mission stops dropping `threatFeeds` and the guard directory is checked.
2. M3 and M4 in the same release as M1.
3. M5, M6, M7 together: the feeds are only useful in Mission once the service refreshes them.
4. M8 to M14 in any order.

## Live tests for the release

New scenarios in `tests/live/scenarios/`, each on its own `mt-<name>` project:

- A threat-listed host is refused on the first try, the agent does not retry, and the objective goes on.
- `https_proxy=... curl <allowed host>` opens the prompt for the proxy host.
- An agent `write` to `.pi/protectme.json` is refused and the step hands off without the change.
- A researcher step in `ask` mode: `curl -sL <url>` asks once with the all-reads choice, and `curl -H @file <url>` asks per host.
- Settings saves the allow list and `threatFeeds` is still in the file.
