# Security Policy

## Trust model

ProtectMe is a Pi extension package. Pi extensions run with the full local permissions of the user account that starts Pi. Review extension source before installing it, pin versions in sensitive environments, and install only from trusted sources.

```bash
pi install npm:@senad-d/protectme@<version>
pi install git:github.com/senad-d/pi-protectme@<tag>
```

ProtectMe is a guardrail for supported Pi `bash` and `powershell` tool calls and Pi user bash commands typed with `!` or `!!`, not a sandbox, firewall, proxy, or operating-system network policy. It only evaluates supported request-making commands that Pi sends through the extension event flow.

ProtectMe reads the text of a command. An agent that sets out to evade it can do so: with a script file, a host built at run time, or a program that connects on its own. ProtectMe stops the plainly written request, the request a prompt injection asks for, and the request to a host you denied or a threat feed lists. Use operating-system or container network controls when every connection must be enforced.

## Implemented security-sensitive behavior

ProtectMe currently:

- inspects supported LLM `bash` tool calls for request-making commands: `curl`, `wget`, `http`, and `https`,
- inspects Pi's `powershell` tool statement by statement: a web cmdlet must show its own destination, a program such as `curl.exe`, `ssh`, or `git` is read by the bash rules, and a string or block that another command runs (`powershell -Command`, `cmd /c`, `Invoke-Expression`, `Start-Process`, a script block) is read as code,
- checks, in a `powershell` command, URLs and IPv4 addresses outside program arguments, `\\server\share` paths, `-ComputerName` on any cmdlet, and proxy variables,
- fails closed in a `powershell` command when the destination or the command that runs comes from a variable or expression, when the command is encoded, when an alias is made for a network command, when `curl` or `wget` without `.exe` would name different hosts as the Invoke-WebRequest alias and as the program, and when a web cmdlet or `.NET` network call shows no destination,
- inspects supported Pi user bash commands typed with `!` or `!!` for the same request-making commands,
- finds those commands behind listed wrappers (such as `sudo`, `env`, `nohup`, `stdbuf`, `timeout`), inside shell structure (subshells, groups, substitutions, `if`/`for`/`while`/`case`, background jobs), and inside command strings (`sh -c`, `bash -c`, `eval`, `watch`, `runuser -c`),
- fails closed, with no approval prompt, when a supported CLI name appears where it cannot be parsed (an unlisted wrapper such as `xargs`, text piped or redirected to another program, an alias, variable, or trap),
- checks destinations in other bash commands: URLs with a scheme, IPv4 addresses, `user@host:path` remotes, git repository arguments written `host:path`, and the host arguments of listed networking tools such as `ssh`, `scp`, `nc`, and `ping`,
- checks what redirects a request: a proxy variable in front of a supported CLI or in an `export`, a proxy option or git config key, the ssh options `HostName`, `ProxyJump`, and `ProxyCommand`, and a bash `/dev/tcp` or `/dev/udp` redirection,
- checks a host without a dot for `curl`, `wget`, and the HTTPie URL, such as `curl vault:8200/v1/secret`,
- fails closed when a variable in front of a supported CLI moves its startup config (`CURL_HOME`, `WGETRC`, `HTTPIE_CONFIG_DIR`, `XDG_CONFIG_HOME`, `HOME`), when a long option abbreviates one that changes the destination, when the host holds a brace list or `curl` glob, and for `wget --span-hosts`,
- blocks agent tool calls that would change its own files (the global and project config, the session file, the block log, the threat feed cache), their directories up to `.pi`, or the startup files `.curlrc`, `.wgetrc`, and `.netrc`; reads of these files and the user's own `!` commands are not blocked, except that a `powershell` command that names one is always blocked,
- excludes local `file://` and `unix://` URLs and Godot's local `res://` and `user://` paths from generic URL detection; unrecognized schemes are still checked,
- fails closed when the request host comes from a shell variable or command substitution, and when the command name itself comes from a shell expansion or glob,
- reads a comment the way bash does: it ends at the line break, and a quote or a backslash in it does not hide the next line,
- reads a heredoc body line by line, so a quote in the body does not hide the commands after the heredoc, and a body that is a script is checked like one,
- ignores file/content tools such as `read`, `write`, and `edit` even if their inputs contain URLs,
- includes a small built-in starter allow list for local development and common developer sites,
- blocks detected network requests when effective `mode` is `block` and the host is not in the effective `allowList`,
- allows unlisted hosts without prompts or blocked-attempt logs when effective `mode` is `allow`,
- refuses a host on a deny list or on an enabled threat feed in both modes, with no prompt,
- treats a request as read-only (for `PROTECTME_SESSION_READS`) only when every option is on a list of harmless ones and neither the URL nor a sent value holds a shell expansion, and never for a request of the `powershell` tool,
- prompts in UI-capable mode on second and later blocked attempts for the same host,
- fails closed when repeated-attempt confirmation is unavailable,
- exposes `/protectme` in TUI mode for config inspection and edits,
- resets per-session blocked-host attempt counters on session start,
- shows config warnings for invalid/unreadable config and ignored invalid allow-list entries.

ProtectMe does not:

- guard shell commands executed outside Pi's `bash` tool-call or `user_bash` event flow,
- fully parse options for every network CLI; outside `curl`, `wget`, `http`, and `https`, it relies on recognizable destinations in the command text and host arguments of listed networking tools,
- see a destination that is built from pieces, decoded at run time, or read from a file or environment variable,
- guard a supported CLI that never appears by name on the command line, such as one called from a script file, decoded at run time, or run from a renamed binary,
- follow a request after it starts: a redirect to another host and the address a name resolves to are not checked,
- execute shell commands itself, apart from one `git ls-files` call when it saves a project config,
- make network calls itself, unless threat feeds are turned on (see below),
- require API keys, tokens, credentials, or secrets,
- send telemetry,
- log allowed requests,
- start background watchers, timers, sockets, or long-lived processes.

## Threat feeds

Threat feeds are off by default. When `threatFeeds.enabled` is `true` in the global config, ProtectMe downloads public blocklists and refuses the hosts on them.

- The setting is read from the global config only. A project config cannot turn feeds on or off or name a source, so a repository cannot make ProtectMe fetch an address.
- A source address must start with `https://` or `file://`. A download that is redirected away from `https` is discarded.
- The download is a plain `GET` with the user agent `protectme-threat-feeds`. It carries no command, host, path, or project data. The publisher of a list sees the address the request comes from.
- Downloads happen at session start when the cache is older than `refreshHours`, and when feeds are turned on in `/protectme`. They never happen when Pi runs with `--offline` or `PI_OFFLINE=1`.
- A feed can only add refusals. It cannot allow a host. A wrong entry is overridden by an allow-list entry for exactly that host.
- Loopback, private, link-local, and reserved addresses in a list are dropped, and a public suffix is never matched, so one bad entry cannot block the local network or every site under a suffix.
- A list is cut at 16 MiB or 400,000 entries. A source that fails keeps its last good entries and is tried again after one hour. An interrupted download writes nothing.
- A cache file that is damaged or was written by hand is read entry by entry: a wrong value is dropped and never stops the guard. The cause of a failed download is stored as a short category, such as `HTTP 404`, so a key in a source address cannot reach the cache or the panel through an error text.
- The cache is written to `~/.pi/agent/protectme-threat-feeds.json` and `protectme-threat-feeds.meta.json` with mode `0600`. A source address can hold a personal key, so only its host name is stored and shown.
- Only hosts written in a command are checked. ProtectMe does not resolve names, so an address list does not cover a request made by name.

## Config reads and writes

ProtectMe reads configuration from:

- global config: `~/.pi/agent/protectme.json`,
- project config: `.pi/protectme.json`.

ProtectMe creates a missing global config file at `~/.pi/agent/protectme.json` with built-in defaults during runtime load. Other config writes happen only through explicit user-facing flows:

- one approval prompt for a repeated blocked request: allow or deny, once, for the session, for the project, or globally,
- `/protectme` TUI editing actions with a project/global save-target confirmation.

Project config writes target `.pi/protectme.json`. Global config writes target `~/.pi/agent/protectme.json`. Writes create parent directories as needed and serialize JSON with two-space indentation. Write failures are shown as errors, and existing config files are not intentionally corrupted or partially rewritten. A field ProtectMe does not know is kept on save.

The agent cannot make these writes. A `write` or `edit` call, or a call of another tool with a path field, that targets one of these files is refused, also through a symbolic link or another letter case. A `bash` or `powershell` command is refused when it names one of them as a redirection target, as an argument of a command that can change files, or inside an inline script. A name written with `~`, `$HOME`, a glob, or a brace list is matched, and so is the directory of a protected file up to `.pi`. On a line with a pipe or a substitution a reading command is trusted only when every command on the line reads. In a `powershell` command no reader is trusted, because PowerShell can change a file through the object a reader returns, and a backslash is read as a folder separator. The check reads the command text: a script that builds the file name at run time is not seen.

Invalid or unreadable loaded config fails closed: ProtectMe uses `mode: "block"` with an empty effective allow list and reports warning metadata.

## Blocked-attempt logs

ProtectMe logs blocked attempts only at:

```text
.pi/agent/protectme_log.jsonl
```

Each JSON line may include:

- timestamp,
- cwd,
- Pi tool name,
- host,
- raw/normalized request target where available,
- attempt count,
- effective mode,
- config source metadata,
- outcome (`blocked`, `denied`, `threat_listed`, `prompt_allowed_<scope>`, `prompt_denied_<scope>`, `prompt_error`, or `prompt_unavailable`),
- command snippet metadata.

Command snippets are bounded, visibly truncated when long, and redacted. Redaction covers URL credentials and query secrets, headers, options, variables, and JSON fields whose name marks a credential (`token`, `secret`, `password`, `api-key`, `authorization`, `cookie`, and similar), a value after `Bearer` or `Basic`, and tokens recognizable by their shape (GitHub, GitLab, OpenAI and Anthropic, Slack, AWS, Google, npm, Hugging Face, JSON Web Tokens). The same redaction applies to the command in the `herdr:blocked` event. Logs can still contain sensitive project paths, hostnames, command structure, or non-redacted arguments. Do not commit or share `.pi/agent/protectme_log.jsonl` from sensitive repositories.

A new log file is created with mode `0600`. The log is never written through a symbolic link at its path: a repository that ships such a link gets no log line, and the block decision stands. A failed log write never changes a decision. It is reported once per session.

Requests to listed hosts are not logged. A request the user allowed in the approval prompt is.

## Safe usage guidance

- Review the built-in starter allow list before relying on ProtectMe for strict network egress control.
- Keep allow-list entries as narrow as practical.
- Prefer project config for repository-specific hosts.
- Use global config only for hosts trusted across projects.
- Review `/protectme` before switching mode to `allow`.
- Treat `mode: "allow"` as a temporary bypass because it lets every unlisted host through. Only the deny list and threat feeds still apply.
- Turn on threat feeds when sessions may read from hosts nobody listed ahead, such as research sessions or `mode: "allow"`.
- Use isolated smoke tests with `pi --no-extensions -e .`.
- Do not commit local `.pi/` state, logs, coverage, generated reports, or package tarballs.

## Reporting vulnerabilities

Please report suspected security vulnerabilities privately by email: <senad.dizdarevic@proton.me>.

For non-sensitive issues, use the repository issue tracker:

<https://github.com/senad-d/pi-protectme/issues>

Do not open public issues for security-sensitive reports that include exploit details, private repository contents, secrets, or credentials.

## Secure development checklist

- Document any new file, shell, network, or credential access added by the extension.
- Keep ProtectMe's scope limited to supported shell-based network request detection unless a new spec approves more.
- Avoid starting background resources in the extension factory.
- Keep package contents minimal with `npm run check:pack`.
- Keep `npm run validate` passing.
- Use isolated smoke tests with `pi --no-extensions -e .`.
