import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";

import { buildThreatFeedIndex, findThreatFeedMatch, parseThreatFeedText } from "../src/threat/feed-parser.ts";
import {
  createThreatFeedService,
  resolveThreatFeedCachePath,
  resolveThreatFeedSummaryPath,
  THREAT_FEED_CACHE_FILE_NAME,
} from "../src/threat/feed-store.ts";

const tmpRoot = await mkdtemp(join(tmpdir(), "protectme-threat-feeds-"));
let caseIndex = 0;

test.after(async () => {
  await rm(tmpRoot, { recursive: true, force: true });
});

test("a feed is read in the common list formats", () => {
  const parsed = parseThreatFeedText(
    [
      "# Title: sample list",
      "; Spamhaus DROP List",
      "! adblock comment",
      "",
      "bad.example",
      "Mixed.Case.Example.",
      "0.0.0.0 hosts-file.example",
      "127.0.0.1\ttabbed.example \t# ignore.example",
      "0.0.0.0 commented.example   ; ignore.example",
      "||adblock.example^",
      "||adblock-option.example^$third-party",
      "*.wildcard.example",
      "https://whole-host.example/",
      "https://shared.example/user/page.html",
      "1.10.16.0/20 ; SBL256894",
      "2001:678:254::/48 ; SBL697648",
      "50.16.16.211",
      "93.184.216.34:443",
      "2001:4860:4860::8888",
      "bad.example",
    ].join("\n"),
    100,
  );

  assert.deepEqual(parsed.domains, [
    "bad.example",
    "mixed.case.example",
    "hosts-file.example",
    "tabbed.example",
    "commented.example",
    "adblock.example",
    "adblock-option.example",
    "wildcard.example",
    "whole-host.example",
  ]);
  assert.deepEqual(parsed.addresses, ["50.16.16.211", "93.184.216.34", "2001:4860:4860::8888"]);
  assert.deepEqual(parsed.ranges, ["1.10.16.0/20", "2001:678:254::/48"]);
  assert.equal(parsed.truncated, false);
});

test("a feed never lists the local machine, a private network, or a large part of the internet", () => {
  const parsed = parseThreatFeedText(
    [
      "0.0.0.0 localhost",
      "127.0.0.1 localhost.localdomain",
      "::1 ip6-localhost",
      "127.0.0.1",
      "10.0.0.0/8",
      "192.168.1.10",
      "172.16.0.0/12",
      "169.254.169.254",
      "0.0.0.0/0",
      "1.0.0.0/4",
      "fe80::/10",
      "::1",
      "single-label",
      "not a host line with words",
      "\"2026-01-01\",\"1.2.3.4\",\"443\"",
    ].join("\n"),
    100,
  );

  assert.deepEqual(parsed, { domains: [], addresses: [], ranges: [], truncated: false });
});

test("a feed longer than the limit is cut and says so", () => {
  const parsed = parseThreatFeedText(["a.example", "b.example", "c.example"].join("\n"), 2);

  assert.deepEqual(parsed.domains, ["a.example", "b.example"]);
  assert.equal(parsed.truncated, true);
  // A list that fits exactly is not cut, whatever follows its last entry.
  for (const text of ["a.example\nb.example\n", "a.example\nb.example\n# end\n\n", "a.example\nb.example\na.example\n"]) {
    assert.equal(parseThreatFeedText(text, 2).truncated, false, JSON.stringify(text));
  }
});

test("a hosts file line can list several names, and an IPv4-mapped entry is read as IPv4", () => {
  const parsed = parseThreatFeedText(
    ["0.0.0.0 one.example two.example # both", "::ffff:8.8.8.8", "::ffff:127.0.0.1", "::ffff:1.2.3.0/120", "::ffff:0:0/96", "[2606:4700::1111]"].join("\n"),
    100,
  );

  assert.deepEqual(parsed.domains, ["one.example", "two.example"]);
  assert.deepEqual(parsed.addresses, ["8.8.8.8", "2606:4700::1111"]);
  assert.deepEqual(parsed.ranges, ["1.2.3.0/24"]);
  assert.deepEqual(findThreatFeedMatch("http://[::ffff:8.8.8.8]/", [buildThreatFeedIndex("f", parsed)]), { feed: "f", entry: "8.8.8.8" });
  assert.deepEqual(findThreatFeedMatch("1.2.3.9", [buildThreatFeedIndex("f", parsed)]), { feed: "f", entry: "1.2.3.0/24" });
});

test("a listed domain covers its subdomains, and a public suffix never matches", () => {
  const indexes = [
    buildThreatFeedIndex("domains", { domains: ["bad.example.com", "evil.co.uk", "com", "co.uk", "pages.dev", "x.pages.dev"], addresses: [], ranges: [] }),
  ];

  assert.deepEqual(findThreatFeedMatch("bad.example.com", indexes), { feed: "domains", entry: "bad.example.com" });
  assert.deepEqual(findThreatFeedMatch("https://cdn.bad.example.com:8443/x", indexes), { feed: "domains", entry: "bad.example.com" });
  assert.deepEqual(findThreatFeedMatch("a.b.evil.co.uk", indexes), { feed: "domains", entry: "evil.co.uk" });
  assert.deepEqual(findThreatFeedMatch("deep.x.pages.dev", indexes), { feed: "domains", entry: "x.pages.dev" });
  for (const host of ["example.com", "notbad.example.com", "good.co.uk", "other.pages.dev", "pages.dev", "localhost", "intranet"]) {
    assert.equal(findThreatFeedMatch(host, indexes), null, host);
  }
});

test("a listed address or range covers the address in every spelling", () => {
  const indexes = [
    buildThreatFeedIndex("first", { domains: [], addresses: ["50.16.16.211"], ranges: [] }),
    buildThreatFeedIndex("second", { domains: [], addresses: ["2001:4860:4860::8888"], ranges: ["1.10.16.0/20", "2001:678:254::/48"] }),
  ];

  assert.deepEqual(findThreatFeedMatch("50.16.16.211", indexes), { feed: "first", entry: "50.16.16.211" });
  assert.deepEqual(findThreatFeedMatch("http://[::ffff:50.16.16.211]/", indexes), { feed: "first", entry: "50.16.16.211" });
  assert.deepEqual(findThreatFeedMatch("1.10.31.255", indexes), { feed: "second", entry: "1.10.16.0/20" });
  assert.deepEqual(findThreatFeedMatch("[2001:678:254:1::5]", indexes), { feed: "second", entry: "2001:678:254::/48" });
  assert.deepEqual(findThreatFeedMatch("2001:4860:4860:0:0:0:0:8888", indexes), { feed: "second", entry: "2001:4860:4860::8888" });
  for (const host of ["50.16.16.212", "1.10.32.0", "2001:678:255::1", "8.8.8.8"]) {
    assert.equal(findThreatFeedMatch(host, indexes), null, host);
  }
});

test("a refresh downloads every source, writes the cache, and later lookups read it", async () => {
  const paths = await createCase({ "domains.txt": "bad.example\n0.0.0.0 worse.example\n", "ranges.txt": "1.10.16.0/20 ; SBL1\n" });
  const service = createThreatFeedService({ now: () => Date.parse("2026-12-24T10:00:00.000Z"), isOffline: () => false });

  const summary = await service.refreshIfStale(paths.settings, paths.agentDir);

  assert.equal(summary.updatedAt, "2026-12-24T10:00:00.000Z");
  assert.deepEqual(
    summary.sources.map((feedSource) => [feedSource.name, feedSource.host, feedSource.entryCount, feedSource.error]),
    [
      ["domains", "local file", 2, undefined],
      ["ranges", "local file", 1, undefined],
    ],
  );
  assert.deepEqual(await service.match("cdn.worse.example", paths.settings, paths.agentDir), { feed: "domains", entry: "worse.example" });
  assert.deepEqual(await service.match("1.10.20.1", paths.settings, paths.agentDir), { feed: "ranges", entry: "1.10.16.0/20" });
  assert.equal(await service.match("good.example", paths.settings, paths.agentDir), null);
  assert.deepEqual(await service.status(paths.settings, paths.agentDir), {
    enabled: true,
    updatedAt: "2026-12-24T10:00:00.000Z",
    entryCount: 3,
    stale: false,
    sources: summary.sources,
  });
  assert.equal((await stat(resolveThreatFeedCachePath(paths.agentDir))).mode & 0o077, 0);
});

test("a refresh runs only when the cache is older than the interval or the sources changed", async () => {
  const paths = await createCase({ "domains.txt": "bad.example\n", "ranges.txt": "" });
  let now = Date.parse("2026-12-24T10:00:00.000Z");
  const service = createThreatFeedService({ now: () => now, isOffline: () => false });

  assert.notEqual(await service.refreshIfStale(paths.settings, paths.agentDir), null);
  now += 23 * 3_600_000;
  assert.equal(await service.refreshIfStale(paths.settings, paths.agentDir), null);
  assert.notEqual(await service.refreshIfStale(paths.settings, paths.agentDir, true), null);
  now += 25 * 3_600_000;
  assert.notEqual(await service.refreshIfStale(paths.settings, paths.agentDir), null);

  const moreSources = { ...paths.settings, sources: [...paths.settings.sources, { name: "extra", url: paths.settings.sources[0].url }] };
  assert.notEqual(await service.refreshIfStale(moreSources, paths.agentDir), null);
  assert.deepEqual(await service.match("bad.example", moreSources, paths.agentDir), { feed: "domains", entry: "bad.example" });
});

test("a source that fails keeps its last good entries and reports the error without its address", async () => {
  const paths = await createCase({ "domains.txt": "bad.example\n", "ranges.txt": "1.10.16.0/20\n" });
  let failing = false;
  let now = Date.parse("2026-12-24T10:00:00.000Z");
  const service = createThreatFeedService({
    now: () => now,
    isOffline: () => false,
    async fetchText(url) {
      if (failing && url.includes("domains")) throw new Error(`HTTP 410 for https://feeds.example/files/exports/PERSONAL-KEY/hostfile`);

      return readFile(new URL(url), "utf8");
    },
  });

  await service.refreshIfStale(paths.settings, paths.agentDir);
  failing = true;
  now += 25 * 3_600_000;
  const summary = await service.refreshIfStale(paths.settings, paths.agentDir);

  assert.equal(summary.sources[0].error, "download failed");
  assert.equal(summary.sources[0].entryCount, 1);
  assert.equal(summary.sources[0].fetchedAt, "2026-12-24T10:00:00.000Z");
  assert.equal(JSON.stringify(summary).includes("PERSONAL-KEY"), false);
  assert.deepEqual(await service.match("bad.example", paths.settings, paths.agentDir), { feed: "domains", entry: "bad.example" });
});

test("a refresh in which every source fails is tried again at the next start", async () => {
  const paths = await createCase({ "domains.txt": "bad.example\n", "ranges.txt": "" });
  let fetches = 0;
  const service = createThreatFeedService({
    now: () => Date.parse("2026-12-24T10:00:00.000Z"),
    isOffline: () => false,
    async fetchText() {
      fetches += 1;
      throw new Error("fetch failed");
    },
  });

  const first = await service.refreshIfStale(paths.settings, paths.agentDir);
  const status = await service.status(paths.settings, paths.agentDir);
  await service.refreshIfStale(paths.settings, paths.agentDir);

  assert.deepEqual(first.sources.map((feedSource) => feedSource.error), ["download failed", "download failed"]);
  assert.equal(status.updatedAt, null);
  assert.equal(status.stale, true);
  assert.equal(fetches, 4);
});

test("a cache or summary file in an unexpected shape is read as absent and replaced by the next download", async () => {
  for (const cache of [{ version: 1, sources: [null] }, { version: 1, sources: {} }, { version: 1, sources: "text" }, { version: 1, sources: [{ name: "x", domains: 5, ranges: [7] }] }, "text", []]) {
    const paths = await createCase({ "domains.txt": "bad.example\n" });
    const cachePath = resolveThreatFeedCachePath(paths.agentDir);
    await mkdir(paths.agentDir, { recursive: true });
    await writeFile(cachePath, JSON.stringify(cache), "utf8");
    await writeFile(resolveThreatFeedSummaryPath(cachePath), JSON.stringify({ version: 1, updatedAt: 5, sources: [null] }), "utf8");
    const service = createThreatFeedService({ now: () => Date.parse("2026-12-24T10:00:00.000Z"), isOffline: () => false });

    assert.equal(await service.match("bad.example", paths.settings, paths.agentDir), null, JSON.stringify(cache));
    assert.equal((await service.status(paths.settings, paths.agentDir)).stale, true, JSON.stringify(cache));
    assert.notEqual(await service.refreshIfStale(paths.settings, paths.agentDir), null, JSON.stringify(cache));
    assert.deepEqual(await service.match("bad.example", paths.settings, paths.agentDir), { feed: "domains", entry: "bad.example" }, JSON.stringify(cache));
  }
});

test("a download that is stopped leaves the files as they were, so the next start downloads again", async () => {
  const paths = await createCase({ "domains.txt": "bad.example\n", "ranges.txt": "" });
  let service;
  let fetches = 0;
  const fetchText = async (url) => {
    fetches += 1;
    // The session ends while the second list is still downloading.
    if (url.includes("ranges")) service.stop();

    return "bad.example\n";
  };
  service = createThreatFeedService({ fetchText, now: () => Date.parse("2026-12-24T10:00:00.000Z"), isOffline: () => false });

  assert.equal(await service.refreshIfStale(paths.settings, paths.agentDir), null);
  assert.equal((await service.status(paths.settings, paths.agentDir)).updatedAt, null);
  assert.equal(await service.match("bad.example", paths.settings, paths.agentDir), null);

  const next = createThreatFeedService({ fetchText: async () => "bad.example\n", now: () => Date.parse("2026-12-24T10:00:05.000Z"), isOffline: () => false });
  assert.notEqual(await next.refreshIfStale(paths.settings, paths.agentDir), null);
  assert.equal(fetches, 2);
});

test("a failed source is tried again after an hour, and a time in the future counts as out of date", async () => {
  const paths = await createCase({ "domains.txt": "bad.example\n", "ranges.txt": "" });
  let now = Date.parse("2026-12-24T10:00:00.000Z");
  let failing = true;
  const fetchText = async (url) => {
    if (failing && url.includes("ranges")) throw Object.assign(new Error("getaddrinfo ENOTFOUND lists.example (key SECRETKEY)"), { code: "ENOTFOUND" });

    return "bad.example\n";
  };
  const service = createThreatFeedService({ fetchText, now: () => now, isOffline: () => false });

  const first = await service.refreshIfStale(paths.settings, paths.agentDir);
  assert.deepEqual(first.sources.map((feedSource) => feedSource.error), [undefined, "ENOTFOUND"]);
  assert.equal(JSON.stringify(first).includes("SECRETKEY"), false);

  now += 30 * 60_000;
  assert.equal(await service.refreshIfStale(paths.settings, paths.agentDir), null);
  now += 31 * 60_000;
  failing = false;
  const second = await service.refreshIfStale(paths.settings, paths.agentDir);
  assert.deepEqual(second.sources.map((feedSource) => feedSource.error), [undefined, undefined]);

  // The clock was wrong when the cache was written: it is not trusted until the next download.
  now -= 5 * 3_600_000;
  assert.equal((await service.status(paths.settings, paths.agentDir)).stale, true);
  assert.notEqual(await service.refreshIfStale(paths.settings, paths.agentDir), null);
});

test("no download happens when Pi is offline, feeds are off, or another session holds the lock", async () => {
  const paths = await createCase({ "domains.txt": "bad.example\n", "ranges.txt": "" });
  let fetches = 0;
  const fetchText = async () => {
    fetches += 1;
    return "bad.example\n";
  };
  const now = () => Date.parse("2026-12-24T10:00:00.000Z");

  assert.equal(await createThreatFeedService({ fetchText, now, isOffline: () => true }).refreshIfStale(paths.settings, paths.agentDir), null);
  assert.equal(
    await createThreatFeedService({ fetchText, now, isOffline: () => false }).refreshIfStale({ ...paths.settings, enabled: false }, paths.agentDir),
    null,
  );

  await mkdir(paths.agentDir, { recursive: true });
  await writeFile(join(paths.agentDir, `${THREAT_FEED_CACHE_FILE_NAME}.lock`), "", "utf8");
  assert.equal(await createThreatFeedService({ fetchText, now, isOffline: () => false }).refreshIfStale(paths.settings, paths.agentDir), null);
  assert.equal(fetches, 0);

  // A lock left by a session that died more than ten minutes ago is taken over.
  const later = () => Date.now() + 11 * 60_000;
  assert.notEqual(await createThreatFeedService({ fetchText, now: later, isOffline: () => false }).refreshIfStale(paths.settings, paths.agentDir), null);
  assert.equal(fetches, 2);
});

test("lookups answer nothing when feeds are off, a source was removed, or there is no cache yet", async () => {
  const paths = await createCase({ "domains.txt": "bad.example\n", "ranges.txt": "1.10.16.0/20\n" });
  const service = createThreatFeedService({ now: () => Date.parse("2026-12-24T10:00:00.000Z"), isOffline: () => false });

  assert.equal(await service.match("bad.example", paths.settings, paths.agentDir), null);
  assert.deepEqual(await service.status(paths.settings, paths.agentDir), { enabled: true, updatedAt: null, entryCount: 0, stale: true, sources: [] });

  await service.refreshIfStale(paths.settings, paths.agentDir);
  assert.equal(await service.match("bad.example", { ...paths.settings, enabled: false }, paths.agentDir), null);
  assert.equal(await service.match("bad.example", { ...paths.settings, sources: paths.settings.sources.slice(1) }, paths.agentDir), null);
  assert.notEqual(await service.match("1.10.16.1", { ...paths.settings, sources: paths.settings.sources.slice(1) }, paths.agentDir), null);
});

test("the summary file holds no entries and the cache holds no source address", async () => {
  const paths = await createCase({ "domains.txt": "bad.example\n", "ranges.txt": "" });
  const service = createThreatFeedService({ now: () => Date.parse("2026-12-24T10:00:00.000Z"), isOffline: () => false });

  await service.refreshIfStale(paths.settings, paths.agentDir);
  const cachePath = resolveThreatFeedCachePath(paths.agentDir);
  const summaryText = await readFile(resolveThreatFeedSummaryPath(cachePath), "utf8");
  const cacheText = await readFile(cachePath, "utf8");

  assert.equal(summaryText.includes("bad.example"), false);
  assert.equal(cacheText.includes("file://"), false);
  assert.equal(summaryText.includes("file://"), false);
});

async function createCase(files) {
  caseIndex += 1;
  const root = join(tmpRoot, String(caseIndex));
  const agentDir = join(root, "agent");
  await mkdir(root, { recursive: true });
  for (const [name, text] of Object.entries(files)) await writeFile(join(root, name), text, "utf8");

  return {
    agentDir,
    settings: {
      enabled: true,
      refreshHours: 24,
      sources: Object.keys(files).map((name) => ({ name: name.replace(/\.txt$/u, ""), url: pathToFileURL(join(root, name)).href })),
    },
  };
}
