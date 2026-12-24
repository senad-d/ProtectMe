import assert from "node:assert/strict";
import { access, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

import {
  appendBlockedAttemptLog,
  appendProtectMeRequestAttemptLog,
  BLOCKED_ATTEMPT_LOG_RETENTION_DESCRIPTION,
  buildCommandSnippetMetadata,
  readRecentBlockedHosts,
  redactSensitiveLogText,
} from "../src/logging/blocked-attempt-log.ts";
import { resolveProtectMeConfigPaths } from "../src/config/index.ts";

const tmpRoot = await mkdtemp(join(tmpdir(), "protectme-blocked-log-"));
let caseIndex = 0;

test.after(async () => {
  await rm(tmpRoot, { recursive: true, force: true });
});

test("blocked attempt creates the project JSONL log when absent", async () => {
  const paths = createCasePaths("blocked");
  const entry = await appendBlockedAttemptLog({
    ...baseBlockedAttemptInput(paths),
    timestamp: "2026-07-03T00:00:00.000Z",
  });
  const lines = await readJsonLines(paths.blockedAttemptLogPath);

  assert.equal(lines.length, 1);
  assert.deepEqual(lines[0], entry);
  assert.equal(lines[0].timestamp, "2026-07-03T00:00:00.000Z");
  assert.equal(lines[0].cwd, paths.cwd);
  assert.equal(lines[0].toolName, "bash");
  assert.equal(lines[0].host, "example.com");
  assert.equal(lines[0].attempt, 1);
  assert.equal(lines[0].mode, "block");
  assert.equal(lines[0].outcome, "blocked");
  assert.equal(lines[0].commandSnippet.snippet, "curl https://example.com");
  assert.equal(lines[0].commandSnippet.truncated, false);
  assert.deepEqual(lines[0].configSources, baseConfigSources(paths));
});

test("multiple blocked attempts append valid JSON lines", async () => {
  const paths = createCasePaths("jsonl");

  await appendBlockedAttemptLog(baseBlockedAttemptInput(paths));
  await appendBlockedAttemptLog({
    ...baseBlockedAttemptInput(paths),
    host: "api.example.com",
    rawUrl: "https://api.example.com/v1",
    normalizedUrl: "https://api.example.com/v1",
    attempt: 2,
    outcome: "prompt_unavailable",
  });

  const lines = await readJsonLines(paths.blockedAttemptLogPath);

  assert.equal(lines.length, 2);
  assert.deepEqual(
    lines.map((line) => line.outcome),
    ["blocked", "prompt_unavailable"],
  );
});

test("allowed requests are not logged", async () => {
  const paths = createCasePaths("allowed");
  const result = await appendProtectMeRequestAttemptLog({
    ...baseBlockedAttemptInput(paths),
    outcome: "allowed",
  });

  assert.deepEqual(result, { logged: false, entry: null });
  await assert.rejects(access(paths.blockedAttemptLogPath), { code: "ENOENT" });
});

test("a prompt allow is logged and is not a recent blocked host", async () => {
  const paths = createCasePaths("prompt-allowed");
  await appendProtectMeRequestAttemptLog({ ...baseBlockedAttemptInput(paths), host: "denied.example", outcome: "prompt_denied_session" });
  const result = await appendProtectMeRequestAttemptLog({ ...baseBlockedAttemptInput(paths), outcome: "prompt_allowed_project" });

  assert.equal(result.logged, true);
  assert.deepEqual(
    (await readJsonLines(paths.blockedAttemptLogPath)).map((line) => line.outcome),
    ["prompt_denied_session", "prompt_allowed_project"],
  );
  assert.deepEqual(await readRecentBlockedHosts(paths.blockedAttemptLogPath), ["denied.example"]);
});

test("long command snippets are truncated and visibly marked", async () => {
  const paths = createCasePaths("truncated");
  const secretCommand = `curl -H 'Authorization: Bearer super-secret-token' https://example.com/${"a".repeat(120)}?token=secret`;
  const entry = await appendBlockedAttemptLog({
    ...baseBlockedAttemptInput(paths),
    command: secretCommand,
    commandSnippetMaxLength: 80,
  });
  const lines = await readJsonLines(paths.blockedAttemptLogPath);

  assert.equal(lines[0].commandSnippet.truncated, true);
  assert.equal(lines[0].commandSnippet.redacted, true);
  assert.equal(lines[0].commandSnippet.maxLength, 80);
  assert.match(lines[0].commandSnippet.snippet, /…\[truncated\]$/u);
  assert.doesNotMatch(lines[0].commandSnippet.snippet, /super-secret-token|token=secret/u);
  assert.deepEqual(lines[0].commandSnippet, entry.commandSnippet);
});

test("blocked-attempt log entries redact sensitive URL, header, cookie, and auth-flag data", async () => {
  const paths = createCasePaths("redacted");
  const command = [
    "curl --user alice:password-one --proxy-user proxy:password-two",
    "-H 'Authorization: Bearer bearer-secret'",
    "-H 'Cookie: session=cookie-secret; theme=light'",
    "-H 'X-API-Key: api-secret'",
    "https://user:password-three@example.com/path?token=query-secret&safe=ok",
    "&& http --auth bob:password-four GET https://api.example.com/v1?api_key=query-key-secret",
  ].join(" ");

  await appendBlockedAttemptLog({
    ...baseBlockedAttemptInput(paths),
    command,
    rawUrl: "https://user:password-three@example.com/path?token=query-secret&safe=ok",
    normalizedUrl: "https://user:password-three@example.com/path?token=query-secret&safe=ok",
  });

  const lines = await readJsonLines(paths.blockedAttemptLogPath);
  const serializedLine = JSON.stringify(lines[0]);

  assert.equal(lines[0].commandSnippet.redacted, true);
  assert.match(lines[0].commandSnippet.snippet, /\[REDACTED\]/u);
  assert.match(lines[0].rawUrl, /\[REDACTED\]@example\.com/u);
  assert.match(lines[0].rawUrl, /token=\[REDACTED\]/u);
  assert.match(lines[0].normalizedUrl, /token=\[REDACTED\]/u);
  assert.doesNotMatch(
    serializedLine,
    /password-one|password-two|password-three|password-four|bearer-secret|cookie-secret|api-secret|query-secret|query-key-secret/u,
  );
});

test("redaction covers credential headers, options, variables, JSON fields, and known token shapes", () => {
  for (const [command, secret] of [
    ["curl -H 'X-Auth-Token: header-secret' https://example.com", "header-secret"],
    ['curl -H "PRIVATE-TOKEN: gitlab-secret" https://example.com', "gitlab-secret"],
    ["curl --oauth2-bearer option-secret https://example.com", "option-secret"],
    ["wget --password=wget-secret --user=bob https://example.com", "wget-secret"],
    ["wget --http-password spaced-secret https://example.com", "spaced-secret"],
    ['curl -d \'{"password":"json-secret","name":"kept"}\' https://example.com', "json-secret"],
    ['curl -d "{\\"api_key\\":\\"escaped-secret\\"}" https://example.com', "escaped-secret"],
    ["GITHUB_TOKEN=variable-secret curl https://example.com", "variable-secret"],
    ['curl -F "api_key=form-secret" https://example.com', "form-secret"],
    ['http POST example.com Authorization:"Bearer httpie-secret-value"', "httpie-secret-value"],
    ["curl https://example.com/ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"],
    ["echo AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"],
    ["curl -u 'me:quoted secret words' https://example.com", "quoted secret words"],
    ['curl --user "me:long secret" https://example.com', "long secret"],
    ["DB_PASS=short-secret curl https://example.com", "short-secret"],
    ['curl -d \'{"client_secret": [  "array-secret"]}\' https://example.com', "array-secret"],
    ['curl "https://example.com/x?X-Amz-Signature=signed-secret&a=1"', "signed-secret"],
    ['curl -b "sid=cookie-secret" https://example.com', "cookie-secret"],
    ["curl --cookie sid=other-cookie https://example.com", "other-cookie"],
    ["curl --cert client.pem:cert-secret https://example.com", "cert-secret"],
    ["mysql -u me -pmysql-secret -h db.example", "mysql-secret"],
    ["sshpass -p ssh-secret ssh me@h.example", "ssh-secret"],
    ['$env:API_TOKEN = "ps-secret"; iwr https://example.com', "ps-secret"],
    ['irm https://example.com -Headers @{ "X-Api-Key" = "hash-secret" }', "hash-secret"],
    ["curl -H 'X: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV' https://example.com", "eyJhbGciOiJIUzI1NiJ9"],
  ]) {
    const redacted = redactSensitiveLogText(command);

    assert.equal(redacted.includes(secret), false, command);
    assert.match(redacted, /\[REDACTED\]/u, command);
  }
  assert.equal(
    redactSensitiveLogText("curl -H 'Accept: application/json' -o out.json https://example.com/a?page=2"),
    "curl -H 'Accept: application/json' -o out.json https://example.com/a?page=2",
  );
  assert.equal(redactSensitiveLogText('curl -d \'{"password":"json-secret","name":"kept"}\' x'), 'curl -d \'{"password":"[REDACTED]","name":"kept"}\' x');
  // What is not a credential stays readable: a cookie file, a port, and an ordinary header.
  for (const command of ["curl -b cookies.txt https://example.com", "ssh -p 2222 me@h.example", "curl -H 'X-Request-Id: 42' https://example.com", "ls -la && pwd"]) {
    assert.equal(redactSensitiveLogText(command), command);
  }
});

test("redaction of a very large repetitive command stays fast", () => {
  for (const text of [`'"api_key":${" ".repeat(100000)}?'`, "token".repeat(60000), "--a".repeat(100000), 'x-key: "'.repeat(40000), "a=b&".repeat(80000), "?".repeat(200000), "eyJ-".repeat(60000), "mysql ".repeat(40000)]) {
    const startedAt = performance.now();

    redactSensitiveLogText(text);
    assert.ok(performance.now() - startedAt < 3000, `${text.slice(0, 12)}… must redact in linear time`);
  }
});

test("the log is not written through a symbolic link at its path", async () => {
  const paths = createCasePaths("symlink");
  const victimPath = join(dirname(paths.cwd), "victim.txt");
  await mkdir(dirname(paths.blockedAttemptLogPath), { recursive: true });
  await writeFile(victimPath, "untouched\n", "utf8");
  await symlink(victimPath, paths.blockedAttemptLogPath);

  await assert.rejects(appendBlockedAttemptLog(baseBlockedAttemptInput(paths)));
  assert.equal(await readFile(victimPath, "utf8"), "untouched\n");
});

test("a new log file is readable by its owner only", { skip: process.platform === "win32" }, async () => {
  const paths = createCasePaths("mode");

  await appendBlockedAttemptLog(baseBlockedAttemptInput(paths));

  assert.equal((await stat(paths.blockedAttemptLogPath)).mode & 0o077, 0);
});

test("command snippet metadata exposes truncation without file writes", () => {
  const metadata = buildCommandSnippetMetadata(`curl https://example.com/${"b".repeat(60)}`, 40);

  assert.equal(metadata.truncated, true);
  assert.equal(metadata.snippet.length, 40);
  assert.equal(metadata.originalLength > metadata.maxLength, true);
  assert.equal(metadata.omittedCharacters > 0, true);
});

test("recent blocked-host reads use a bounded tail window for large logs", async () => {
  const paths = createCasePaths("recent-tail");
  const oldLogText = buildSyntheticOldLogText(10_000);
  const tailLogText = buildRecentTailLogText();

  await mkdir(dirname(paths.blockedAttemptLogPath), { recursive: true });
  await writeFile(paths.blockedAttemptLogPath, `${oldLogText}${tailLogText}`, "utf8");

  const hosts = await readRecentBlockedHosts(paths.blockedAttemptLogPath, 4, {
    chunkBytes: 37,
    maxScanBytes: Buffer.byteLength(tailLogText, "utf8") + 1,
  });

  assert.deepEqual(hosts, ["newest.example.com", "duplicate.example.com", "latest.example.com", "tail-old.example.com"]);
  assert.equal(hosts.some((host) => host.startsWith("old-")), false);
});

test("recent blocked-host reads preserve the first record and unterminated last record across tiny chunks", async () => {
  const paths = createCasePaths("recent-tiny-chunks");
  const text = [
    JSON.stringify({ host: "first.example.com" }),
    JSON.stringify({ host: "last.example.com" }),
  ].join("\n");

  await mkdir(dirname(paths.blockedAttemptLogPath), { recursive: true });
  await writeFile(paths.blockedAttemptLogPath, text, "utf8");

  assert.deepEqual(await readRecentBlockedHosts(paths.blockedAttemptLogPath, 5, {
    chunkBytes: 1,
    maxScanBytes: Buffer.byteLength(text),
  }), ["last.example.com", "first.example.com"]);
  assert.deepEqual(await readRecentBlockedHosts(paths.blockedAttemptLogPath, 1, {
    chunkBytes: 1,
  }), ["last.example.com"]);
});

test("recent blocked-host reads discard an incomplete record at the scan boundary", async () => {
  const paths = createCasePaths("recent-partial-boundary");
  const oldest = `${JSON.stringify({ host: "oldest.example.com" })}\n`;
  const newest = `${JSON.stringify({ host: "newest.example.com" })}\n`;

  await mkdir(dirname(paths.blockedAttemptLogPath), { recursive: true });
  await writeFile(paths.blockedAttemptLogPath, oldest + newest, "utf8");

  assert.deepEqual(await readRecentBlockedHosts(paths.blockedAttemptLogPath, 5, {
    chunkBytes: 7,
    maxScanBytes: Buffer.byteLength(newest) + 5,
  }), ["newest.example.com"]);
});

test("recent blocked-host reads handle empty or missing logs and a zero host limit", async () => {
  const paths = createCasePaths("recent-empty");
  assert.deepEqual(await readRecentBlockedHosts(paths.blockedAttemptLogPath), []);

  await mkdir(dirname(paths.blockedAttemptLogPath), { recursive: true });
  await writeFile(paths.blockedAttemptLogPath, "", "utf8");
  assert.deepEqual(await readRecentBlockedHosts(paths.blockedAttemptLogPath), []);

  await writeFile(paths.blockedAttemptLogPath, `${JSON.stringify({ host: "example.com" })}\n`, "utf8");
  assert.deepEqual(await readRecentBlockedHosts(paths.blockedAttemptLogPath, 0), []);
});

test("blocked-attempt log retention policy is explicit and documentation-only", async () => {
  const readme = await readFile(new URL("../README.md", import.meta.url), "utf8");

  assert.match(BLOCKED_ATTEMPT_LOG_RETENTION_DESCRIPTION, /append-only/u);
  assert.match(BLOCKED_ATTEMPT_LOG_RETENTION_DESCRIPTION, /does not compact, upload, or delete/u);
  assert.match(BLOCKED_ATTEMPT_LOG_RETENTION_DESCRIPTION, /bounded tail window/u);
  assert.match(readme, /append-only/u);
  assert.match(readme, /bounded tail window/u);
  assert.match(readme, /Delete or truncate `\.pi\/agent\/protectme_log\.jsonl`/u);
});

function createCasePaths(name) {
  caseIndex += 1;

  return resolveProtectMeConfigPaths({
    cwd: join(tmpRoot, `${caseIndex}-${name}`, "project"),
    homeDir: join(tmpRoot, `${caseIndex}-${name}`, "home"),
  });
}

function baseBlockedAttemptInput(paths) {
  return {
    logPath: paths.blockedAttemptLogPath,
    cwd: paths.cwd,
    toolName: "bash",
    command: "curl https://example.com",
    rawUrl: "https://example.com",
    normalizedUrl: "https://example.com",
    host: "example.com",
    attempt: 1,
    mode: "block",
    configSources: baseConfigSources(paths),
    outcome: "blocked",
  };
}

function baseConfigSources(paths) {
  return [
    {
      source: "global",
      path: paths.globalConfigPath,
      status: "missing",
    },
    {
      source: "project",
      path: paths.projectConfigPath,
      status: "missing",
    },
  ];
}

function buildSyntheticOldLogText(count) {
  let text = "";

  for (let index = 0; index < count; index += 1) {
    text += `${JSON.stringify({ host: `old-${index}.example.com`, padding: "x".repeat(80) })}\n`;
  }

  return text;
}

function buildRecentTailLogText() {
  return [
    JSON.stringify({ host: "tail-old.example.com" }),
    "{malformed",
    JSON.stringify({ host: "duplicate.example.com" }),
    JSON.stringify({ host: "latest.example.com" }),
    JSON.stringify({ host: "duplicate.example.com" }),
    JSON.stringify({ host: "newest.example.com" }),
  ].join("\n").concat("\n");
}

async function readJsonLines(path) {
  const text = await readFile(path, "utf8");

  return text
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
}
