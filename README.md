<p align="center">
  <img alt="ProtectMe logo" src="img/icon.svg" width="128">
</p>

<p align="center">
  <a href="https://pi.dev"><img alt="pi package" src="https://img.shields.io/badge/pi-package-6f42c1?style=flat-square" /></a>
  <a href="https://www.npmjs.com/package/@senad-d/protectme"><img alt="npm" src="https://img.shields.io/npm/v/%40senad-d%2Fprotectme?style=flat-square" /></a>
  <a href="LICENSE"><img alt="license" src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" /></a>
  <a href="https://sonarcloud.io/summary/new_code?id=senad-d_ProtectMe"><img alt="Quality Gate Status" src="https://sonarcloud.io/api/project_badges/measure?project=senad-d_ProtectMe&metric=alert_status" /></a>
</p>

<p align="center">
  Network access guardrails for <a href="https://pi.dev">pi</a>.
  <br />Let agents and direct Pi bash commands reach only approved network destinations from the terminal.
</p>

---

ProtectMe is a Pi extension for coding agents. It guards supported shell-network requests made by Pi agents or direct `!`/`!!` user bash commands, checks destinations against global and project allow lists, and blocks disallowed hosts before execution.

<table align="center">
  <tr>
    <th>ProtectMe demo</th>
  </tr>
  <tr>
    <td align="center">
      <img src="img/demo.gif" alt="ProtectMe demo: inspect and edit network guard configuration inside pi" title="ProtectMe demo" width="760">
    </td>
  </tr>
</table>

- **Network guard boundary:** covers supported `curl`, `wget`, `http`, and `https` invocations from Pi agent `bash` and `powershell` calls and Pi user bash commands.
- **Allow-list and deny-list policy:** default `block` mode permits a small developer starter list and denies other unknown hosts; a deny list refuses hosts outright in both modes; `allow` mode lets unlisted hosts through.
- **Threat feeds (optional):** downloaded lists of known bad hosts are refused in both modes. Off until you turn them on.
- **Project-aware configuration:** trusted project config can extend global allow lists and override mode.
- **Prompted approvals:** a repeated blocked request opens one prompt: allow or deny, once, for the session, for the project, or globally.
- **Self-protection:** the agent cannot change ProtectMe's config, session lists, log, or the startup files of `curl` and `wget`.
- **Secret-aware logging:** blocked-attempt logs are local, bounded, and redact common credential-bearing command fragments.

> **Security:** pi packages run with your full system permissions. ProtectMe is a guardrail for supported Pi command flows, not a sandbox, firewall, or proxy. Read [`SECURITY.md`](SECURITY.md).

## Table of Contents

- [Quick Start](#quick-start)
- [Installation](#installation)
- [Configuration](#configuration)
- [Approval prompt](#approval-prompt)
- [Commands and Tools](#commands-and-tools)
- [Troubleshooting](#troubleshooting)
- [Development and Validation](#development-and-validation)
- [Update and Uninstall](#update-and-uninstall)
- [Publishing](#publishing)
- [License](#license)

---

## Quick Start

```bash
pi install npm:@senad-d/protectme
```

Review the built-in starter allow list and add any narrow project-specific hosts as shown in [Configuration](#configuration), then start pi:

```bash
pi
```

Open the ProtectMe panel:

```text
/protectme
```

Try a guarded request through Pi:

```text
Ask the agent to run curl https://example.com only if ProtectMe allows the host; otherwise explain the block.
```

ProtectMe guards supported request-making shell commands. It does not run scanners or require API credentials. It makes no network calls of its own unless you turn on [threat feeds](#threat-feeds).

---

## Installation

| Scope | Command | Notes |
| --- | --- | --- |
| Global | `pi install npm:@senad-d/protectme` | Loads in every trusted pi project. |
| Project-local | `pi install npm:@senad-d/protectme -l` | Writes to `.pi/settings.json` in the current project. |
| One run | `pi -e npm:@senad-d/protectme` | Try without changing settings. |
| Git | `pi install git:github.com/senad-d/ProtectMe@<tag>` | Pin a tag or commit. |
| Local checkout | `pi --no-extensions -e .` | Develop or smoke-test this repository in isolation. |

Source checkout:

```bash
git clone https://github.com/senad-d/ProtectMe.git
cd ProtectMe
npm ci
npm run validate
pi --no-extensions -e .
```

---

## Configuration

ProtectMe reads JSON config from global and project-local files. It does not require secrets. On runtime load, it creates a missing global config at `~/.pi/agent/protectme.json` with the built-in defaults; project config is still only written when you confirm a `/protectme` edit or pick a project choice in the approval prompt.

| Scope | Path | Notes |
| --- | --- | --- |
| Global | `~/.pi/agent/protectme.json` | Applies across projects. `PI_CODING_AGENT_DIR` moves this path in standard Pi installations. |
| Project | `.pi/protectme.json` | Applies only when Pi reports the project as trusted. Inside a linked git worktree, this path resolves to the main worktree, so saved entries outlive the worktree. On save, ProtectMe adds `protectme.json` and `.gitignore` to `.pi/.gitignore` unless git already tracks the config. |
| Session | The file named by `PROTECTME_SESSION_CONFIG` | Optional. Holds the hosts allowed or denied "for session". Without it they are kept in memory until the session ends. |
| Block log | `.pi/agent/protectme_log.jsonl` | Append-only local log for blocked attempts and for choices made in the approval prompt. Requests to listed hosts are not logged. Resolves to the main worktree like project config, and ProtectMe writes a `.gitignore` next to it when none exists. |
| Threat feed cache | `~/.pi/agent/protectme-threat-feeds.json` and `protectme-threat-feeds.meta.json` | Written only when [threat feeds](#threat-feeds) are on. The first file holds the downloaded lists, the second what the last download got. |

Schema:

```json
{
  "mode": "block",
  "allowList": ["example.com", "api.example2.com", "172.16.0.0/12"],
  "denyList": ["tracker.example"],
  "threatFeeds": { "enabled": true }
}
```

Fields:

| Field | Required | Meaning |
| --- | --- | --- |
| `mode` | No | `"block"` blocks disallowed hosts. `"allow"` permits unlisted hosts without prompts or blocked-attempt logs. Denied hosts and hosts on a threat feed are refused in both modes. |
| `allowList` | No | Host entries allowed in `block` mode. Entries are normalized and deduplicated. |
| `denyList` | No | Host entries refused in both modes, in the same format as `allowList`. A deny entry wins over an allow entry: with `example.com` allowed and `api.example.com` denied, `api.example.com` is refused. A denied host is refused at once, with no prompt. |
| `threatFeeds` | No | Global config only. Turns on downloaded lists of known bad hosts. See [Threat feeds](#threat-feeds). |

A missing global config is initialized automatically with `mode: "block"` and this built-in starter allow list:

```json
{
  "mode": "block",
  "allowList": [
    "localhost",
    "127.0.0.1",
    "::1",
    "pi.dev",
    "github.com",
    "npmjs.com",
    "registry.npmjs.org",
    "nodejs.org"
  ]
}
```

Resolution order:

- Built-in starter entries load first.
- Global config appends additional `allowList` entries.
- Trusted project config appends additional `allowList` entries.
- Global and trusted project `denyList` entries are joined. The starter list has none.
- Trusted project `mode` overrides global `mode` when present.
- `threatFeeds` is read from the global config only. In a project config it is ignored and reported as a warning.
- Untrusted project config is ignored without reading project-local contents.
- A field ProtectMe does not know is kept when ProtectMe saves the file.
- Invalid or unreadable loaded config fails closed with `mode: "block"` and an empty effective allow list. Deny entries of the config that is still valid keep applying.

Host matching rules:

- `example.com` allows `example.com`, paths on that host, and child subdomains such as `api.example.com`.
- `api.example2.com` allows itself and child subdomains, but not parent domain `example2.com`.
- Public suffix entries such as `com` or `co.uk` are ignored and reported as warnings.
- A suffix that is also a host of its own, such as `s3.amazonaws.com` or `github.io`, matches only that exact host and never the sites under it.
- Single-label non-localhost entries such as `internal-service` match only that exact host.
- `localhost`, IPv4, and IPv6 entries match exactly, including ports such as `localhost:3000`.
- An address range entry such as `172.16.0.0/12` or `2001:db8::/32` matches every address inside it. Ranges match addresses only, never names.
- An IPv6 address matches in any spelling. An IPv4-mapped address such as `[::ffff:10.0.0.5]` is the IPv4 host `10.0.0.5`.
- Local subdomains such as `app.localhost` are not covered by `localhost`; add `app.localhost` or another exact local hostname to your project allow list when needed.

Session file:

- Set the environment variable `PROTECTME_SESSION_CONFIG` to a file path to keep the session lists in a file. A host program sets it to share one list between several Pi sessions.
- The file has the shape `{ "allowList": ["example.com"], "denyList": ["tracker.example"] }`. ProtectMe creates it on the first "for session" choice and reads it on every request.
- Session entries apply on top of the config: a session deny wins over every allow, and a config deny wins over a session allow.
- `PROTECTME_SESSION_READS` is a separate setting for research sessions. `ask` opens the prompt on the first try of a read-only `curl` or `wget` request and adds the row "Allow all read-only requests for this session". `open` lets read-only requests through unasked.
- A request is read-only when it only fetches a URL that is written out in full. Every option must be on a short list of harmless ones, such as `-s`, `-L`, `-o`, `--max-time`, and a literal `-H` header. A body, upload, method, cookie, credential, proxy, or `-H @file` option makes the request one that sends data, and so does a shell variable or command substitution in the URL or in a sent value. Such a request keeps the normal per-host prompt.

Blocked-attempt log retention:

- `.pi/agent/protectme_log.jsonl` is append-only local state for blocked attempts and prompt choices.
- ProtectMe reads recent entries with a bounded tail window and does not compact, upload, or delete the log.
- Delete or truncate `.pi/agent/protectme_log.jsonl` if you want to clear local history.

### Threat feeds

Threat feeds are public lists of hosts known for malware, phishing, or botnet control. ProtectMe can download them, refresh them on a schedule, and refuse every host on them. They are off by default, because turning them on makes ProtectMe fetch the lists over the network.

Turn them on in `/protectme` (row `Threat feeds`) or in the global config:

```json
{
  "threatFeeds": {
    "enabled": true,
    "refreshHours": 24,
    "sources": [{ "name": "company", "url": "https://lists.example.com/bad-hosts.txt" }]
  }
}
```

| Field | Default | Meaning |
| --- | --- | --- |
| `enabled` | `false` | Downloads the lists and refuses the hosts on them. |
| `refreshHours` | `24` | Hours between downloads. At least 1. |
| `sources` | none | More lists, each with a `name` and an `https://` or `file://` `url`. A source with the name of a built-in one replaces it. |
| `defaultSources` | `true` | `false` leaves the built-in lists out, so only `sources` are used. |

Built-in lists, each under its own terms of use:

| Name | Holds | Publisher |
| --- | --- | --- |
| `spamhaus-drop`, `spamhaus-drop-v6` | Address ranges run by criminal operations | [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) |
| `feodo-tracker` | Botnet control server addresses | [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) |
| `urlhaus-online` | Hosts that serve malware now | [malware-filter](https://gitlab.com/malware-filter/urlhaus-filter), from abuse.ch URLhaus |
| `hagezi-tif-mini` | About 125,000 threat intelligence domains | [HaGeZi DNS blocklists](https://github.com/hagezi/dns-blocklists) |

How a feed is used:

- A host on a feed is refused at once, with no prompt, in both modes: `ProtectMe denied network request to <host>: the host is listed by threat feed "<name>".`
- A listed domain covers its subdomains. A listed range covers its addresses.
- An allow-list entry for exactly that host overrides a feed. An entry for a parent domain does not: with `example.com` allowed and `cdn.example.com` listed, `cdn.example.com` is refused. Add `cdn.example.com` to the allow list if the listing is wrong.
- A feed never lists the local machine or a private network. Loopback, private, link-local, and reserved addresses in a list are dropped.
- Only hosts written in the command are checked. ProtectMe does not resolve a name to its address.

How a feed is fetched:

- At session start, when the cache is older than `refreshHours` or the sources changed. The download runs beside the session and never delays it. One session downloads at a time.
- Never when Pi runs with `--offline` or `PI_OFFLINE=1`. ProtectMe then reads the cache another session or program wrote.
- A list is read in the common plain-text shapes: one domain, address, or range per line, hosts file lines (`0.0.0.0 bad.example`), and adblock rules (`||bad.example^`). A URL with a path lists one page of a host and is skipped.
- A source that fails keeps the entries of its last good download and is tried again after one hour, at the next session start. `/protectme` shows the entry count, the time of the last download, and each failed source with a short cause such as `HTTP 404`.
- A download that the end of a session interrupts writes nothing. The next session downloads again.
- A list is cut at 16 MiB or 400,000 entries.
- The request carries no data about you or your project. The publisher of a list sees the address your machine downloads from.

Cloud providers do not publish their managed threat lists, and abuse.ch needs a personal key for its own exports. To use such a list, add it as a source: an export address with your key in it, or a `file://` path that another program keeps up to date. The address of a source is never written to the cache, the log, or the panel.

---

## Approval prompt

The first request to an unlisted host is blocked, and the agent is told to repeat it if the host is needed. The repeat opens the prompt. A session without a UI cannot ask, so the request stays blocked.

```text
ProtectMe blocked a read-only network request.
Hosts: api.example.org, cdn.example.net
Saves: example.org (and its subdomains), example.net (and its subdomains)
```

- The first line says whether the request is read-only or sends data. Read-only means a `curl` or `wget` call that only fetches a URL written out in full, as described under [Session file](#configuration).
- `Hosts` lists every unlisted host of the command. One choice applies to all of them.
- `Saves` is what a saved choice writes for each host: the registrable domain, which covers its subdomains. An IP address or `localhost` is saved as it is.

Choices:

| Choice | Effect |
| --- | --- |
| `Allow once` | This call runs. Nothing is saved. |
| `Allow for session` | The hosts are allowed until the session ends, or in the session file when `PROTECTME_SESSION_CONFIG` is set. |
| `Allow for project` | Adds the entries to `allowList` in `.pi/protectme.json`. |
| `Allow globally` | Adds the entries to `allowList` in `~/.pi/agent/protectme.json`. |
| `Deny once` | This call is blocked. Nothing is saved. Cancelling the prompt does the same. |
| `Deny for session` | The hosts are refused for the session, with no further prompt. |
| `Deny for project` | Adds the entries to `denyList` in `.pi/protectme.json`. |
| `Deny globally` | Adds the entries to `denyList` in `~/.pi/agent/protectme.json`. |

The list shows the four deny choices first, so the cursor starts on `Deny once`. The project choices are missing when the project is not trusted. A choice whose config file is invalid or unreadable is missing too. A host that is itself a public suffix, such as `co.uk`, cannot be a list entry, so its prompt offers only `Deny once` and `Allow once`. To save another entry than the suggested one, use `/protectme` or edit the config file.

A host on the deny list or on a threat feed never reaches the prompt.

Other extensions can follow the prompt: ProtectMe emits `herdr:blocked` on `pi.events` with `{ active: true, id, label, guard }` when the prompt opens and `{ active: false, id }` when it closes. `guard` holds the command with secrets redacted, the hosts, the reason, the saved entry and the choice labels.

ProtectMe also emits `protectme:ready` on `pi.events` with `{}` after each successful session startup loads config and updates status. Subscribe before startup to observe it; a failed startup emits nothing. This signals that the guard initialized, not that any particular request is allowed.

---

## Commands and Tools

| Surface | Name | Use it for |
| --- | --- | --- |
| Command | `/protectme` | Inspect effective config, edit project settings, and view recent blocked hosts in Pi TUI mode. |
| Event guard | `tool_call` | Block unsupported destinations in agent `bash` and `powershell` tool calls before execution, and agent changes to ProtectMe's own files. |
| Event guard | `user_bash` | Block unsupported destinations in direct Pi `!`/`!!` user bash commands before execution. |
| Custom tools | None | ProtectMe is event-based and does not register agent tools. |

Guarded request CLIs:

- `curl`
- `wget`
- `http`
- `https`

Destinations in any other command are checked too, whichever program runs:

- A URL with a scheme anywhere in the command, such as `git clone https://...`, `pip install https://...`, a URL inside `python3 -c "..."` or `node -e "..."`, a heredoc, or a variable assignment. The generic URL scan treats `file://` and `unix://` as local paths or sockets, and Godot's `res://` and `user://` as local project and user-data paths. These schemes do not count as URL destinations. Other schemes, including unrecognized ones, are checked.
- An IPv4 address anywhere in the command. `0.0.0.0` is a bind address and ignored.
- A `user@host:path` remote, such as `git@host:team/repo.git`, and the repository argument of `git clone`, `fetch`, `pull`, `push`, `ls-remote`, `remote`, `submodule`, and `archive --remote` written as `host:path`.
- The host argument of a networking tool: `ssh`, `mosh`, `scp`, `rsync`, `sftp`, `nc`, `ncat`, `netcat`, `telnet`, `ftp`, `ping`, `traceroute`, `tracepath`, `mtr`, `dig`, `nslookup`, `host`, `whois`, `nmap`, `socat`, and `openssl s_client -connect`. The first host of such a tool counts even without a dot, such as an SSH config alias.
- The ssh options that redirect a connection: `-o HostName=`, `-o ProxyJump=`, and `-o ProxyCommand=`, for `ssh`, `scp`, and `sftp`.
- A proxy named in a variable, a git config key, or an option: `export https_proxy=host:3128`, `git -c http.proxy=host:3128`, `pip install --proxy host:3128`.
- A bash socket device in a redirection: `cat < /dev/tcp/host/80`, `exec 3<>/dev/tcp/host/443`.
- The page argument of `agent-browser open` and `agent-browser tab new`.

These follow the same allow list, deny list, and approval prompt as a guarded CLI. Reserved suffixes such as `.test`, `.invalid`, and `.localhost` do not exempt a destination. If a fixture URL (for example, in a Docker build argument) triggers a block, approve just that host once or add it to the trusted project’s allow list if you need it regularly. A destination written with a shell variable (`ssh $HOST`, `git clone https://$HOST/repo`) is blocked outright.

ProtectMe finds a guarded CLI in these places and checks its host like a plain command:

- Behind a wrapper: `command`, `env`, `exec`, `nice`, `sudo`, `time`, `timeout`, `nohup`, `setsid`, `stdbuf`, `taskset`, `chrt`, `ionice`, `unshare`, `doas`, `runuser`, `systemd-run`.
- Inside shell structure: subshells `( ... )`, groups `{ ...; }`, command and process substitution `$( ... )` and `<( ... )`, background jobs with `&`, function bodies, and `if`, `elif`, `else`, `while`, `until`, `for`, and `case` statements.
- Inside a command string: `sh -c`, `bash -c`, `zsh -c`, `dash -c`, `ksh -c`, `eval`, `watch`, and `runuser -c`.

A command is blocked outright, with no approval prompt, when ProtectMe cannot tell what a guarded CLI would contact:

- A guarded CLI name appears somewhere ProtectMe cannot parse, such as behind an unlisted wrapper (`xargs curl`, `strace curl`, `find -exec curl`), in text piped or redirected to another program (`echo 'curl ...' | sh`), or in an alias, variable, or trap. Run the request as a plain command instead.
- The request host comes from a shell variable or command substitution (`curl $URL`, `curl "https://$HOST/x"`). A variable after a literal host is fine (`curl "https://api.example.com/$PATH"`, `curl localhost:$PORT`).
- The command name itself comes from a shell expansion or glob (`$CMD ...`, `${C}rl ...`, `/usr/bin/cur? ...`). A literal name after an expanded directory is fine (`$HOME/bin/tool`).
- The request host holds a brace list or a `curl` glob, which expands to several hosts (`curl "https://{a,b}.example/x"`, `curl https://host[1-3].example/x`). Braces after the host are fine (`curl https://api.example.com/{a,b}`).
- A variable in front of a guarded CLI moves the startup file it reads (`CURL_HOME=dir curl ...`, `WGETRC=file wget ...`, `HOME=dir curl ...`).
- A long option is an abbreviation of one that changes the destination (`wget --exec=http_proxy=...`, `curl --prox ...`). Write the option name in full.
- `wget --span-hosts` or `wget -H`, which follows links to hosts that are not in the command.
- The request host is written with a backslash, which `curl` and a URL parser read as different hosts (`curl 'http://a\@b/'`).
- A `powershell` command that can connect names no destination ProtectMe can read, or hides what it runs. See [the powershell tool](#the-powershell-tool).

A guarded CLI name or a URL is treated as plain text, and not blocked, in commands that never run their arguments: `grep`, `rg`, `which`, `command -v`, `type`, `man`, `ls`, `cat`, `echo`, `printf`, `head`, `tail`, `sort`, `uniq`, `wc`, common file commands, `go doc`, and `git` subcommands such as `commit`, `log`, `diff`, and `show`. Package installs such as `brew install wget` and `npm install http` may name a guarded CLI, but a URL in them is still checked. The exemption is dropped when the text could reach another program: the command redirects to a file, or the line has a pipe or substitution and any other command on it is not in this list. `tee` writes a file, so it is not in this list.

A redirection target is a file, never a request host: `curl -s https://example.com/x > out.txt` checks `example.com` only. A comment is not read, and it ends at the line break whatever it holds, so the command on the next line is checked. A heredoc body is read line by line: a quote in it hides nothing after the heredoc, and each line is checked as a command, because a body can be a script.

A host is read the way the CLI reads it: `curl http:/host` and `curl http:///host` name `host`, a host may hold an underscore, and every positional of `curl` and `wget` is a URL, also `name=@host/path` and one after an empty argument (`curl -A "" https://host`). With HTTPie a first word of letters only is the method when another word follows, so `http PURGE cache.local/x` names `cache.local`.

URL-bearing proxy and resolver options are treated as additional destinations, and so is a proxy variable in front of the command (`https_proxy=host:3128 curl ...`, `env ALL_PROXY=... curl ...`). A host without a dot counts for `curl`, `wget`, and the HTTPie URL, as in `curl vault:8200/v1/secret`. Static option sources that can hide destinations, such as `curl --config` or `wget --input-file`, fail closed. A bare number in a target position, such as the value of an option ProtectMe does not know, also fails closed instead of being read as an IPv4 shorthand host.

ProtectMe's own files are closed to the agent. A file tool that targets one is refused, and so is a shell command that names one outside a plain read:

- The global and project config, the session file, the block log, and the threat feed cache.
- The startup files that set where `curl` and `wget` connect and which credentials they send: `.curlrc`, `.wgetrc`, and `.netrc`.
- The directory of each of these files, up to `.pi`: `rm -rf .pi` and `mv ~/.pi/agent /tmp/x` are refused. `.pi/skills` and other folders beside them are not.
- A name written with `~`, `$HOME`, a glob, or a brace list is matched: `rm $HOME/.pi/agent/protectme.json`, `rm .pi/protect*.json`, `rm .pi/{protectme,x}.json`.
- Reads stay open: the `read` tool, `cat`, `grep`, `jq`, and `git diff` are not refused. On a line with a pipe or a substitution a reader is trusted only when every command on the line reads, so `echo .pi/protectme.json | xargs rm` is refused. Your own `!` commands are never refused for this reason.
- In the `powershell` tool every command that names one of these files is refused, a read too, because PowerShell can change a file through the object a reader returns: `(ls .pi\protectme.json).Delete()`. Use the `read` tool to look at a config.


What ProtectMe cannot see:

- ProtectMe inspects only the text of the command. It is not a network sandbox.
- A destination that is not written in the command is not checked. Examples: a host built from pieces or decoded at run time, a bare hostname passed to a program that is not a listed networking tool, and a URL read from a file or environment variable by a script.
- A guarded CLI that never appears by name on the command line is not checked. Examples: a script file that calls `curl`, a command decoded at run time (`base64 -d | sh` with no CLI name in the text), and a renamed or copied binary.
- Network access a program makes on its own is not checked. Examples: `rustup-init` downloading a toolchain, `cargo` fetching crates, `npm install`, `pip install`, `git clone`, scripts in any language, and anything a downloaded installer does after it starts.
- Where a request goes after it starts is not checked. Examples: a redirect that `curl -L` follows from an allowed host to another host, and the address a name resolves to.
- The file protection reads the command text like everything else. A script that builds the file name at run time is not seen.
- PowerShell is not parsed as a language. A variable that carries a command or a host from an earlier statement is not followed, and a `.NET` call is covered by any URL or address in the same command, also one that belongs to another statement.
- Use OS or container network controls when you need every outbound connection enforced.

Suggested workflow:

1. Start with `/protectme` to inspect mode, trust status, and allow-list counts.
2. Keep `mode` as `block` and add only the narrow project-specific hosts you need, such as `app.localhost` for local subdomain testing.
3. Let the agent or direct Pi `!`/`!!` commands run supported request CLIs normally.
4. Read the approval prompt before choosing: check the hosts and the `Saves` line, and prefer the narrowest scope that does the job.

### The powershell tool

Pi's `powershell` tool exists on Windows. ProtectMe cuts its command into statements and reads each one by what runs it:

- A web cmdlet must show its own destination: `Invoke-WebRequest`, `iwr`, `Invoke-RestMethod`, `irm`, `Start-BitsTransfer`, `Test-NetConnection`, `Test-Connection`, `Resolve-DnsName`, `Send-MailMessage`, `Enter-PSSession`, `New-PSSession`, `Test-WSMan`. The value of `-Uri`, `-Proxy`, `-ComputerName`, `-Source`, `-Server`, or `-SmtpServer` and every positional are destinations. A URL in another statement or in a comment does not cover for it.
- A program is read by the bash rules above: `curl.exe`, `wget.exe`, `ssh`, `scp`, `git`, `nslookup`, `ping`, `tracert`, and the rest. `where`, `findstr`, `winget`, `choco`, and `scoop` are among the commands that may name a guarded CLI.
- `curl` and `wget` without `.exe` are Invoke-WebRequest in Windows PowerShell and separate programs in PowerShell 7. When the two would read a line as different destinations, the line is blocked: `curl -Uri https://host -OutFile out.txt`. Write `Invoke-WebRequest` or `curl.exe`.
- In every statement that is not a program, a URL with a scheme and an IPv4 address are destinations. `Write-Host` and `Select-String` are text while nothing reads their output back.
- A `\\server\share` path, `-ComputerName` on any cmdlet, and a proxy variable (`$env:HTTPS_PROXY = 'host:3128'`, `setx HTTPS_PROXY host:3128`) are destinations.
- Code that another command runs is read as code: `powershell -Command "..."`, `cmd /c ...`, `wsl ...`, `Invoke-Expression`, `Start-Process`, `Start-Job`, `Invoke-Command`, a script block, a `$(...)` in a string, `[scriptblock]::Create('...')`, and text piped into `iex`.
- A `.NET` call that connects (`[Net.Sockets.TcpClient]`, `New-Object Net.WebClient`, `.DownloadString(`) is checked by the URLs, addresses, and quoted host names in the command.

A `powershell` command is blocked outright, with no approval prompt, in these cases:

- The destination comes from a variable or an expression: `iwr $url`, `irm -Uri (Get-Content url.txt)`, `iwr @params`. A variable after a literal host is fine: `iwr https://api.example.com/$id`.
- The command that runs comes from a variable or is built from pieces: `& $cmd`, `iex $text`, `iex ('iw' + 'r host')`, `iex "$tool host"`.
- The command is encoded: `powershell -EncodedCommand ...`.
- `Set-Alias` or `New-Alias` gives a network command another name.
- A web cmdlet or a `.NET` call shows no destination at all.
- The command is nested more than 12 levels deep.

A request from the `powershell` tool is never read-only for `PROTECTME_SESSION_READS`. It takes the per-host prompt.

---

## Troubleshooting

| Problem | Try |
| --- | --- |
| Unexpected block | Run `/protectme`, inspect mode and counts, then add the intended host to project config or global config. A block that says "the host is on the deny list" needs the entry removed from `denyList` in the config or the session file. |
| A good host is "listed by threat feed" | Add exactly that host to the allow list. An entry for its parent domain does not override a feed. |
| "only the user changes it" | The agent tried to change a ProtectMe file or a `curl`/`wget` startup file. Make the change yourself, in `/protectme`, an editor, or a `!` command. |
| Threat feeds show no entries | Open `/protectme` and read the `Threat feeds` row. Pi started with `--offline` never downloads; a host program or an online session must refresh the cache. |
| Config warning | Fix invalid JSON, schema errors, unreadable files, or ignored invalid allow-list entries. |
| Project config ignored | Trust the project in Pi or use global config. ProtectMe does not read untrusted `.pi/protectme.json`. |
| Prompt unavailable | Use Pi TUI mode for confirmation prompts, or edit config manually. Repeated attempts fail closed without UI confirmation. |
| Direct shell command was not blocked | Run commands through Pi `!`/`!!`; commands outside Pi are outside ProtectMe's boundary. |
| Unlisted CLI was not blocked | ProtectMe checks recognizable destinations in the command text but cannot see connections the program makes on its own. Use OS or container network controls for full coverage. |
| Need a temporary bypass | Set project config to `{ "mode": "allow" }`, then switch back to `block` when finished. Denied hosts and hosts on a threat feed stay refused. |
| Want a clean smoke test | Run `pi --no-extensions -e .` from this repository. |

---

## Development and Validation

```bash
npm ci
npm run typecheck
npm run lint
npm run format:check
npm run test
npm run test:coverage
npm run check:pack
npm run validate
```

Isolated interactive smoke test:

```bash
pi --no-extensions -e .
```

`npm run validate` includes type checking, ESLint, formatting checks, script syntax checks, automated tests, and package dry-run validation. CI runs the same validation chain.

Project docs:

- [`docs/STRUCTURE.md`](docs/STRUCTURE.md) — repository layout and runtime boundaries.
- [`docs/manual-smoke-test.md`](docs/manual-smoke-test.md) — isolated Pi smoke-test checklist.
- [`docs/configuration-tui-design-standard.md`](docs/configuration-tui-design-standard.md) — `/protectme` TUI design standard.
- [`specs/spec-protectme-architecture.md`](specs/spec-protectme-architecture.md) — architecture plan.
- [`specs/spec-protectme-guidelines.md`](specs/spec-protectme-guidelines.md) — implementation guidelines.
- [`specs/spec-protectme-tasks.md`](specs/spec-protectme-tasks.md) — implementation task list.

---

## Update and Uninstall

```bash
pi update --extensions                    # update installed pi packages
pi update npm:@senad-d/protectme          # update ProtectMe only
pi remove npm:@senad-d/protectme          # remove global install
pi remove npm:@senad-d/protectme -l       # remove project-local install
```

---

## Publishing

ProtectMe publishes to npm as `@senad-d/protectme`.

```bash
npm login
npm whoami
node scripts/publish-npm.mjs
```

Run the publish script only from a clean working tree after updating `CHANGELOG.md`.

---

## License

MIT
