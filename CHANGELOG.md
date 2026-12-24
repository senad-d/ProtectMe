# Changelog

## 0.4.0 - Unreleased

Security review of 0.3.1. Closes the bypasses below, adds threat feeds, and removes several false blocks.

Bypasses closed:

- The agent can no longer change ProtectMe's own files. A `write` or `edit` call, and a `bash` or `powershell` command outside a plain read, is refused for the global and project config, the session file, the block log, and the threat feed cache. Before, `echo '{"mode":"allow"}' > .pi/protectme.json` switched the guard off. The startup files `.curlrc`, `.wgetrc`, and `.netrc` are closed the same way. Your own `!` commands are not affected.
- A proxy in front of a supported CLI is a destination: `https_proxy=host:3128 curl ...`, `env ALL_PROXY=... curl ...`. So is a proxy in `export`, in `git -c http.proxy=`, and in `--proxy` of any command. A variable that moves the startup config (`CURL_HOME`, `WGETRC`, `HTTPIE_CONFIG_DIR`, `XDG_CONFIG_HOME`, `HOME`) in front of a supported CLI fails closed.
- A host without a dot is checked for `curl`, `wget`, and the HTTPie URL: `curl vault:8200/v1/secret`, `wget -qO- web:3000`. Before, such a request produced no candidate and ran.
- A host written with a brace list or a `curl` glob fails closed: `curl "https://{a,b}.example/x"`, `curl https://host[1-3].example/x`. So does a brace group next to the host: `wget https://good.example{/x,.other.example/y}`.
- A host written with a backslash fails closed. `curl 'http://a\@b/'` connects to `b`, while a URL parser reads `a`.
- `curl http:/host` and `curl http:///host` are read as `http://host`, and a host with an underscore is checked. Before, both ran unchecked.
- Every positional of `curl` and `wget` is a URL, also `name=@host/path` and one after an empty argument, as in `curl -A "" https://host`. Before, these were skipped.
- With HTTPie a first word of letters only is the method when another word follows, so the URL after it is checked without a dot too: `http PURGE cache/x`.
- A long option that abbreviates one that changes the destination fails closed: `wget --exec=http_proxy=...`, `curl --prox ...`. `curl --expand-<option>` is read as the option it expands.
- `wget --span-hosts` and `wget -H` fail closed. `wget --dns-servers` is a destination and `wget --input-metalink` fails closed.
- Bash socket devices are destinations: `cat < /dev/tcp/host/80`, `exec 3<>/dev/tcp/host/443`.
- The ssh options `-o HostName=`, `-o ProxyJump=`, and `-o ProxyCommand=` are destinations for `ssh`, `scp`, and `sftp`. Before, `ssh -o HostName=other.example localhost` was checked as `localhost`.
- A git repository argument written `host:path` without a user is a destination: `git clone host.example:team/repo.git`. A refspec such as `v1.2.3:v1.2.3` is not.
- `agent-browser open <page>` and `agent-browser tab new <page>` are destinations.
- `tee` is no longer treated as a command that only prints. `echo 'curl ... | sh' | tee run.sh` is blocked like the same text redirected to a file.
- A comment no longer hides the line after it. Before, `echo ok # it's fine` followed by a line with `curl` ran unchecked, because the apostrophe was read as the start of a string. A backslash at the end of a comment did the same. The same lines hid a change to a ProtectMe file.
- A quote in a heredoc body no longer hides the commands after the heredoc. Before, `cat <<EOF` with an apostrophe in its body, followed by a line with `ssh host` or `nc host 443`, ran unchecked, and a `curl` after it was blocked as unreadable even for an allowed host. A heredoc body is now read line by line.
- Pi's `powershell` tool is inspected. Before, it was not inspected at all. A web cmdlet must show its own destination, a program such as `curl.exe`, `ssh`, or `git` is read by the bash rules, and code that another command runs (`powershell -Command`, `cmd /c`, `Invoke-Expression`, `Start-Process`, a script block, text piped into `iex`) is read as code. `\\server\share` paths, `-ComputerName`, and proxy variables are destinations. A destination or a command that comes from a variable, an encoded command, an alias for a network command, and a `.NET` network call without a destination fail closed. `curl` and `wget` without `.exe` are blocked when Windows PowerShell and PowerShell 7 would read the line as different destinations. See "The powershell tool" in the README.
- The file protection covers the directory of each protected file up to `.pi` (`rm -rf .pi`), and names written with `~`, `$HOME`, a glob, or a brace list. A `powershell` command that names a protected file is refused, a read too, and its backslash paths are understood.
- The block log is no longer written through a symbolic link at its path, and a new log file has mode `0600`.
- An IPv6 address matches in any spelling, and an IPv4-mapped address such as `[::ffff:1.2.3.4]` matches entries for `1.2.3.4`.

Session reads (`PROTECTME_SESSION_READS`):

- A request of the `powershell` tool is never read-only.
- A request is read-only only when every option is on a list of harmless ones and neither the URL nor a sent value holds a shell expansion. Before, every request without a body, upload, or method option passed, so `curl -H @file`, `curl --url-query @file`, `curl -b cookies.txt`, `curl -n`, and `curl "https://host/?k=$SECRET"` ran unasked in `open` mode. They now take the normal per-host prompt.

Threat feeds:

- New `threatFeeds` setting in the global config, off by default. When on, ProtectMe downloads public lists of known bad hosts, refreshes them every `refreshHours` (default 24), and refuses every host on them with no prompt: `ProtectMe denied network request to <host>: the host is listed by threat feed "<name>".` The log outcome is `threat_listed`.
- Built-in lists: Spamhaus DROP (IPv4 and IPv6), abuse.ch Feodo Tracker, the malware-filter URLhaus mirror, and HaGeZi threat intelligence mini. `sources` adds lists by `https://` or `file://` address, and `defaultSources: false` leaves the built-in ones out.
- An allow-list entry for exactly the listed host overrides a feed. An entry for a parent domain does not.
- Loopback, private, and reserved addresses in a list are dropped, and a public suffix never matches.
- ProtectMe never downloads when Pi runs with `--offline` or `PI_OFFLINE=1`. It then reads the cache.
- A source that fails keeps its last good entries and is tried again after one hour. A download that the end of a session interrupts writes nothing. A damaged cache file is read entry by entry and never stops the guard.
- `/protectme` has a `Threat feeds` row that shows the entry count and the last download and switches the feeds on or off.

Changed behavior:

- `denyList` and threat feeds apply in `mode: "allow"` too. Before, mode `allow` skipped the deny list.
- A failed log write no longer replaces the block reason with an extension error. The decision stands and the failure is reported once per session.
- A public suffix that is also a host of its own, such as `s3.amazonaws.com` or `github.io`, is a valid entry that matches only that exact host. Before, the prompt saved it and the entry was then ignored. A host that is an ICANN suffix, such as `co.uk`, gets only `Deny once` and `Allow once` in the prompt.
- `allowList` and `denyList` take address ranges: `172.16.0.0/12`, `2001:db8::/32`.
- A field ProtectMe does not know is kept when it saves a config file.

False blocks removed:

- A redirection target is a file, not a host. Before, `curl -s https://example.com/x > out.txt` was blocked as a request to `out.txt`.
- A URL with an empty host part names no destination. Before, `sqlite:///dev.db` was blocked as a request to `sqlite`.
- `wget --max-redirect 5`, `wget --start-pos`, `wget --backups`, and `curl --parallel-max-host 2` are no longer blocked as unknown bare numbers.
- A single-label proxy such as `curl -x squid:3128` is a normal host that can be approved. Before, it was blocked outright.
- A comment is not read: a URL or a CLI name after `#` no longer blocks the command.
- `where`, `findstr`, `winget`, `choco`, and `scoop` may name a guarded CLI, like `which` and `brew`.

Other:

- The command scan is linear in the command length. Before, a 1 MB heredoc took 87 seconds inside the tool call, and 100 KB about one second.
- Redaction also covers credential headers such as `X-Auth-Token` and `PRIVATE-TOKEN`, options such as `--oauth2-bearer` and `--password`, variables such as `GITHUB_TOKEN=`, JSON fields, a value after `Bearer` or `Basic`, and tokens recognizable by their shape. The command in the `herdr:blocked` event uses the same redaction.
- The first-block sentence and the prompt reason are unchanged, so programs that read them keep working.
- `tracert` and `pathping` are networking tools whose host argument is checked.
- Bumped the package and lockfile version to 0.4.0.

## 0.3.1 - Unreleased

- Documented how to approve fixture URLs without exempting reserved hostnames from the network policy. Added regression tests for `.test`, `.invalid`, and `.localhost` destinations.

## 0.3.0 - Unreleased

- Bumped the package and lockfile version to 0.3.0.
- ProtectMe emits `protectme:ready` on `pi.events` with `{}` after session startup loads config and updates status. A failed startup does not emit it.

## 0.2.3 - Unreleased

- Fixed false network destination detections for Godot's local `res://` and `user://` paths. Other URL schemes, including unrecognized ones, continue to be checked by the generic scanner.

## 0.2.2 - 2026-11-28

Security: closes a network guard bypass reported for 0.2.1. A supported CLI outside plain command position produced no request candidate, so the command ran unchecked. Examples: `(curl ...)`, `{ curl ...; }`, `if ...; then curl ...; fi`, `nohup curl ...`, `echo <url> | xargs curl`, `for u in <url>; do curl "$u"; done`.

- Requests inside subshells, groups, command and process substitution, background jobs, function bodies, and `if`, `while`, `until`, `for`, and `case` statements are checked by host.
- New wrappers are unwrapped: `nohup`, `setsid`, `stdbuf`, `taskset`, `chrt`, `ionice`, `unshare`, `doas`, `runuser`, `systemd-run`.
- Command strings are parsed as commands: `sh -c`, `bash -c`, `zsh -c`, `dash -c`, `ksh -c`, `eval`, `watch`, `runuser -c`.
- A supported CLI name that ProtectMe cannot parse blocks the command outright, with no approval prompt. This covers unlisted wrappers such as `xargs`, `strace`, and `find -exec`, text piped or redirected to another program, aliases, variables, and traps.
- A request whose host comes from a shell variable or command substitution is blocked outright: `curl $URL`, `curl "https://$HOST/x"`. Before, such a target was ignored and the request ran. A variable after a literal host is still checked by that host: `curl "https://api.example.com/$PATH"`.
- A command whose name comes from a shell expansion or glob is blocked outright: `$CMD ...`, `${C}rl ...`, `/usr/bin/cur? ...`.
- A supported CLI name is plain text in commands that never run their arguments, such as `grep`, `which`, `man`, `echo`, `git commit -m`, and `brew install`, unless the text could reach another program through a pipe, substitution, or file redirect.
- Destinations are checked in every bash command, not only after `curl`, `wget`, `http`, and `https`: URLs with a scheme, IPv4 addresses, `user@host:path` remotes, and the host arguments of networking tools (`ssh`, `mosh`, `scp`, `rsync`, `sftp`, `nc`, `ncat`, `netcat`, `telnet`, `ftp`, `ping`, `traceroute`, `tracepath`, `mtr`, `dig`, `nslookup`, `host`, `whois`, `nmap`, `socat`, `openssl s_client -connect`). They use the same lists and approval prompt. Before, `git clone https://...`, `python3 -c "...urlopen('https://...')"`, and `nc host 80` ran unchecked.
- A URL is plain text in commands that never open a connection, such as `echo`, `grep`, and `git commit -m`, unless the text could reach another program.
- Changed behavior: `echo 'curl https://example.com' | sh` and similar lines are now blocked. `curl $URL` is now blocked instead of allowed.

## 0.2.1 - 2026-11-26

- The prompt lists the deny choices first: `Deny once`, `Deny for session`, `Deny for project`, `Deny globally`, then the four allow choices. The list's cursor starts on its first row, so a stray Enter no longer approves a request. The labels are unchanged.

## 0.2.0 - 2026-11-26

The approval prompt. One list replaces the three steps of the old prompt, and a choice can be saved for the session, the project or everywhere.

- New `denyList` in the config, with the same entry format as `allowList`. A deny entry wins over an allow entry. A denied host is refused at once, with no prompt and no hint to repeat the request.
- The prompt is one list: `Allow once`, `Allow for session`, `Allow for project`, `Allow globally`, `Deny once`, `Deny for session`, `Deny for project`, `Deny globally`. A cancelled prompt is `Deny once`. The project choices are left out for an untrusted project, and a scope whose config file is broken is left out too.
- Removed the editor step and the "choose config" step from the prompt. `/protectme` still edits entries by hand.
- The prompt lists every unlisted host of the command, and the choice applies to all of them. Before, it asked about the first host only and let the others run.
- The prompt says whether the request is read-only or sends data, and what a saved choice writes: `Saves: example.org (and its subdomains)`. It no longer shows config paths or an attempt number.
- Session scope for every request: allowed and denied hosts are kept in memory until the session ends, or in the JSON file named by `PROTECTME_SESSION_CONFIG` (`{ "allowList": [], "denyList": [] }`). The file is created on the first save and read on every call, so several sessions can share it.
- With `PROTECTME_SESSION_READS=ask`, "Allow reads from the listed hosts for this session" is replaced by `Allow for session`. "Allow all read-only requests for this session" stays as a ninth row.
- ProtectMe emits `herdr:blocked` on `pi.events` when the prompt opens (`{ active: true, id, label, guard }`) and when it closes (`{ active: false, id }`). `guard` holds the redacted command, the hosts, the reason, the entry a choice saves and the option labels.
- Allows and denies from the prompt are logged, one line per host: `prompt_allowed_once|session|project|global` and `prompt_denied_once|session|project|global`. A refusal by a deny list is logged as `denied`. `prompt_denied` is gone, and a failed save is logged as `prompt_error`.
- A refusal by a deny list reads `ProtectMe denied network request to <host>: the host is on the deny list.` The first-block sentence is unchanged.
- `/protectme` edits keep the `denyList` of the file they write.
- Simplified network guard decisions and approval text formatting, and verified that multi-host audit records are still written in order.
- Bumped the package and lockfile version to 0.2.0.

## 0.1.8 - Unreleased

- Bumped ProtectMe to 0.1.8 and updated the Pi development dependencies to 1.6.0.
- `PROTECTME_SESSION_READS=ask` now asks on the first try of a read-only request instead of blocking it silently first (Mission 2026-11-22: every website approval said "Attempt: 2"). The prompt adds "Allow all read-only requests for this session", which lets every later read-only request of the session through unasked. A request that sends data keeps the silent first block.
- Saving the project config adds `protectme.json` and `.gitignore` to `.pi/.gitignore`, appending missing lines to an existing file, unless git already tracks `.pi/protectme.json`.

## 0.1.7 - Unreleased

- Bumped the package and lockfile version to 0.1.7.
- Replaced repeated session-read mode unions with a shared type alias to address Sonar maintainability guidance.

Session reads, for a host that runs a research session (Mission my-shop 2026-11-14: 41 "Allow once" prompts while a researcher fetched public pages from 30 hosts).

- `PROTECTME_SESSION_READS=ask` adds the choice "Allow reads from the listed hosts for this session" to the repeated-attempt prompt of a read-only request. The prompt lists every read-only host of the command that is not on the allow list; the choice allows read-only requests to them until the session ends and writes no config.
- `PROTECTME_SESSION_READS=open` lets read-only `curl` and `wget` requests through without a block or a prompt.
- Read-only means no body, form, upload or method option (`-d`, `--data*`, `-F`, `--form*`, `-T`, `--upload-file`, `-X`, `--request`, `--json`, `--post-*`, `--method`, `--body-*`). Anything else, HTTPie included, keeps the per-host prompt in both modes, and so do the user's own bash commands.
- Unset or any other value: no change.

## 0.1.6 - Unreleased

- Bumped the package and lockfile version to 0.1.6.
- Replaced backtracking-prone git worktree entry parsing with linear string operations.
- Refactored bounded, newest-first blocked-host log reads into an async iterator that stops once enough hosts are found.
- Fixed curl option values such as `--retry 2` being read as request hosts (`0.0.0.2`). Completed the curl, wget, and HTTPie value-flag tables from `curl --help all` and the wget and HTTPie manuals.
- Fixed flags that take no value (`curl -O`, `wget --page-requisites`, `wget -h`, `http --form`, `http --chunked`, `http --multipart`, `http --headers`, `http -c`) hiding the URL after them from the guard.
- A bare number in a target position now fails closed as an unsupported option, with an honest reason, instead of being read as an IPv4 shorthand host.
- Project config and the blocked-attempt log now resolve to the main worktree when Pi runs inside a linked git worktree, so saved allow-list entries and the audit log outlive temporary worktrees.
- The blocked-attempt log directory now gets a `.gitignore` for the log file when none exists, so `git add -A` does not commit it.
- First-attempt block guidance now says that repeating the same request asks the user when a prompt UI exists, and says not to retry when it does not.
- Documented that ProtectMe inspects only `curl`, `wget`, and HTTPie command lines and is not a network sandbox.

## 0.1.0 - Unreleased

- Simplified the TUI footer status to show only the globe icon, without the allow-list site count.
- Pinned TypeScript to the supported 6.0 release line and blocked incompatible Dependabot upgrades until `typescript-eslint` supports them.
- Added a manual npm publish workflow that reads the package version, validates package contents, publishes with provenance, and pushes a matching release tag.
- Consolidated bash URL extractor option parsing to reduce Sonar-reported duplication.
- Reworked bash target-token loop advancement to avoid unused assignment lint failures.
- Replaced host-normalization trailing-dot regex with linear string scanning.
- Simplified bash variable-assignment matching with a concise word-character class.
- Reduced bash command segment-splitting and tokenizing complexity with focused scan-state helpers.
- Moved curl/wget and HTTPie long- and short-option token skipping into extractor loop update steps.
- Replaced complex blocked-attempt sensitive-key matching with explicit helpers.
- Replaced blocked-attempt URL credential and query-parameter redaction with linear scanning to avoid backtracking-prone matching.
- Combined consecutive `/protectme` panel render-line pushes for cleaner array construction.
- Wrapped recent blocked-host line formatting callbacks to pass intended arguments explicitly.
- Updated package keywords to improve discovery for Pi network-access guardrail, allow-list, and agent-security use cases.
- Added a built-in starter allow list for local development and common developer sites, plus docs for adding local subdomains such as `app.localhost`.
- Added five lively, text-free SVG application icon variants and refreshed the primary ProtectMe icon asset.
- Added five dark, text-free globe safety SVG application icon variants and refreshed the primary icon to the first dark globe variant.
- Added five refined dark globe-lock SVG variants based on `icon-globe-safe-v2.svg`, with closed/vector-clipped edges for cleaner line endings.
- Prepared ProtectMe package identity as `@senad-d/protectme`.
- Added an `npm run open:google` helper that opens Google in the default browser.
- Added approved project definition brief and three implementation specs.
- Documented planned network guard behavior, config schema, TUI plan, and security model.
- Replaced template runtime examples with a preparation-only extension entry point.
- Added non-functional config, policy, logging, events, and UI registration shells.
- Added ProtectMe config types, deterministic path helpers, and missing-config defaults.
- Aligned ProtectMe config paths with Pi config-directory helpers, including the configured project directory name and custom global agent directory.
- Implemented config JSON parsing, validation, merge order, allow-list normalization, and write-back helpers.
- Implemented host normalization and allow-list matching helpers with warning metadata for ignored invalid entries.
- Prevented public suffix and unintended single-label allow-list entries from authorizing arbitrary child domains.
- Enforced fail-closed effective config behavior whenever any loaded global or trusted-project config is invalid or unreadable.
- Restored automated validation metadata checks and added a dependency-free `test:coverage` script that emits `coverage/lcov.info` for Sonar.
- Serialized ProtectMe config mutations for prompt and `/protectme` edits, with unique temporary write paths for same-millisecond writes.
- Added clean blocked-host prompt suggestion helpers using registrable-domain detection with exact-host fallbacks.
- Implemented bash request command extraction for supported `curl`, `wget`, `http`, and `https` invocations.
- Hardened bash request extraction for approved wrappers, proxy/resolver option destinations, and fail-closed static config/input-file sources.
- Implemented blocked-attempt JSONL logging helpers with bounded, redacted command snippets.
- Expanded blocked-attempt log redaction for URL credentials, sensitive query values, cookies, API keys, and auth flags.
- Registered first-attempt `tool_call` blocking for disallowed bash network requests with logging and agent guidance.
- Added `user_bash` guarding for Pi `!`/`!!` commands using the same supported request detection, prompts, logging, and fail-closed behavior.
- Added focused Pi-context integration tests for lifecycle reload resets, project trust propagation, command mode gating, TUI custom UI contracts, RPC prompts, and guidance delivery.
- Switched first-attempt guidance from follow-up user messages to non-displayed custom guidance messages so blocked calls do not queue unintended user-authored turns.
- Added second-attempt ProtectMe prompts for allow-once, project/global allow-list writes, keep-blocked, and no-UI fail-closed outcomes.
- Converted repeated-attempt prompt failures into explicit fail-closed ProtectMe block results with bounded `prompt_error` logs.
- Verified `mode: "allow"` bypass behavior for supported bash request CLIs without prompts or blocked-attempt logs.
- Added session lifecycle handling that resets ProtectMe attempt counters, shows mode/site-count status, reports config warnings, and clears status on shutdown.
- Honored Pi project trust before loading project ProtectMe config, with ignored-project status in session and TUI surfaces.
- Added the initial `/protectme` TUI information panel with responsive wide, narrow, and tiny layouts for config paths, mode, site counts, and recent blocked hosts.
- Added `/protectme` TUI editing actions for write-target selection, mode toggles, project/global allow-list additions, removals, refreshes, and safe write-error reporting.
- Replaced preparation-phase documentation with implemented user guidance for installation, config schema, merge behavior, matching rules, block/prompt flow, `/protectme`, logs, validation, smoke testing, and security-sensitive behavior.
- Added final package-content validation coverage and a documented manual isolated Pi smoke-test checklist.
- Refreshed module registration comments and composition tests to describe current pure-helper roles.
- Extracted shared ProtectMe config edit helpers for prompt and `/protectme` write flows.
- Refreshed ProtectMe session footer status and bounded config warnings after successful `/protectme` edits.
- Bounded `/protectme` recent blocked-host log reads and documented append-only log cleanup guidance.
- Split the `/protectme` TUI panel into separate command, component, action, rendering, and shared-type modules.
- Standardized CI dependency installation on `npm ci --ignore-scripts` to match Sonar lockfile validation.
- Reworked the `/protectme` TUI into a one-box configuration/info layout with in-panel mode confirmation, allow-list entry confirmation, blocked-host log viewing, compact `🌐 (n sites)` status text, and final confirmation before repeated-attempt prompt config writes.
- Added runtime initialization for missing global `~/.pi/agent/protectme.json` files and moved config-save target selection into final confirmation prompts.
- Reformatted README with package badges, quick start, installation, configuration, troubleshooting, update/uninstall, and publishing guidance.
