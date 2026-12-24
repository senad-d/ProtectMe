# Manual isolated Pi smoke test

Use this checklist to verify ProtectMe manually without loading unrelated installed Pi extensions.

## Preconditions

- Dependencies are installed with `npm install`.
- Automated validation passes before manual testing:

```bash
npm run validate
```

## Start isolated Pi

From the repository root, run:

```bash
pi --no-extensions -e .
```

`--no-extensions` prevents globally/user-installed extensions from changing behavior. `-e .` loads only this local ProtectMe extension.

## Smoke checklist

Inside the isolated Pi TUI session:

1. Run `/protectme`.
2. Verify the ProtectMe panel opens in TUI mode.
3. Verify the one-box panel shows `CONFIGURATION` above `INFO`, the global config path, project trust path, effective mode, and global/project site counts.
4. Open `Effective mode`, cancel once, then open it again, choose project or global config in the confirmation, and confirm a mode change; verify the panel stays open and returns to the top of `CONFIGURATION`.
5. Open `Edit allow-list entry`, cancel once, then add a harmless host, choose project or global config in the confirmation, and confirm; verify counts refresh without closing the panel.
6. Open `Recent blocked hosts`; verify it appears inside the same box, then return to the main panel.
7. Press `q` to close the panel.
8. Ask the agent to run a harmless non-network URL literal command such as `echo https://example.invalid`; it should not be blocked because no supported request CLI is used.
9. Run `!echo https://example.invalid`; it should not be blocked because no supported request CLI is used.
10. Optional agent guard check: ask the agent to run `curl https://example.invalid/protectme-smoke`. ProtectMe should block before the command proceeds. Repeat the request: one prompt opens with the host, a `Saves:` line and eight choices (`Allow once` to `Deny globally`). Choose **Deny once**.
11. Optional user bash guard check: run `!curl https://example.invalid/protectme-user-smoke`. ProtectMe should return a blocked bash result before the command proceeds. Repeat it and choose **Deny for session** in the prompt. Run it a third time: it is refused at once with "the host is on the deny list" and no prompt.
12. Reopen `/protectme` and verify recent blocked hosts/counts refresh if an optional guard check was performed.
13. Optional file protection check: ask the agent to add `example.invalid` to `.pi/protectme.json` with its write or edit tool. The call should be refused with "only the user changes it". Run `!cat .pi/protectme.json`; it should not be refused.
14. Optional redirect check: ask the agent to run `curl -s https://github.com/robots.txt > robots.txt`. It should run: the redirection target is a file, not a host.
15. Optional threat feed check: in `/protectme`, open `Threat feeds`, confirm `Save threat feeds on to global config`, close the panel, and reopen it after a few seconds. The row should read `ON` and its description should show an entry count and a download time. Ask the agent to run `curl https://transfer.sh/`; it should be refused with "listed by threat feed" and no prompt. Turn the feeds off again when done.
16. Optional `powershell` tool check, on Windows only: ask the agent to run `Invoke-WebRequest https://example.invalid/protectme-ps` with the `powershell` tool. It should be blocked like the `curl` request, and so should `curl.exe -s https://example.invalid/protectme-ps2`. `Get-ChildItem | Select-String curl` should run, and `Remove-Item -Recurse .\.pi` should be refused with "only the user changes it".

## Evidence template

Use this template when recording a real isolated Pi TUI smoke run. Keep screenshots/logs local unless they are safe to share.

```markdown
- Date:
- ProtectMe commit/version:
- Pi version:
- Command run: `pi --no-extensions -e .`
- Project trust state observed:
- `/protectme` opened in TUI mode: yes/no
- One-box configuration/info layout displayed: yes/no
- In-panel mode confirmation and allow-list confirmation required a project/global save choice and stayed open after changes: yes/no
- In-panel recent blocked hosts view displayed: yes/no
- Agent non-network URL literal was not blocked: yes/no/not run
- User `!echo https://example.invalid` was not blocked: yes/no/not run
- Agent `curl https://example.invalid/protectme-smoke` was blocked before execution: yes/no/not run
- User `!curl https://example.invalid/protectme-user-smoke` was blocked before execution: yes/no/not run
- Repeated-attempt prompt result, if run:
- Agent edit of `.pi/protectme.json` was refused: yes/no/not run
- Threat feeds downloaded and refused a listed host: yes/no/not run
- Cleanup performed:
- Blockers or unexpected behavior:
```

## Cleanup

The optional guard check may create local runtime state under `.pi/agent/`, including `protectme_log.jsonl`. This path is gitignored and excluded from package contents. The threat feed check writes `protectme-threat-feeds.json` and `protectme-threat-feeds.meta.json` to `~/.pi/agent/` and sets `threatFeeds.enabled` in `~/.pi/agent/protectme.json`. Delete the project state if you want a clean working tree:

```bash
rm -rf .pi/agent
```

Do not commit local `.pi/` state or smoke-test logs.
