import assert from "node:assert/strict";
import test from "node:test";

import {
  isHostAllowed,
  isIpInRange,
  matchAllowedHost,
  normalizeAllowListEntries,
  normalizeHostInput,
  overlapsNonPublicRange,
  parseCidr,
  parseIpAddress,
} from "../src/policy/index.ts";

test("host normalization strips URL syntax, ports, case, paths, and trailing dots", () => {
  assert.deepEqual(hostSummary(" HTTPS://Example.COM:443/path?q=1#section "), {
    host: "example.com",
    kind: "dns",
    warnings: [],
  });
  assert.deepEqual(hostSummary("Example.com."), {
    host: "example.com",
    kind: "dns",
    warnings: [],
  });
  assert.deepEqual(hostSummary("localhost:3000/status"), {
    host: "localhost",
    kind: "localhost",
    warnings: [],
  });
});

test("host normalization supports IPv4 and IPv6 hosts", () => {
  assert.deepEqual(hostSummary("127.0.0.1:8080/api"), {
    host: "127.0.0.1",
    kind: "ip",
    warnings: [],
  });
  assert.deepEqual(hostSummary("https://[2001:db8::1]:443/api"), {
    host: "2001:db8::1",
    kind: "ip",
    warnings: [],
  });
  assert.deepEqual(hostSummary("[2001:db8::2]:8443/api"), {
    host: "2001:db8::2",
    kind: "ip",
    warnings: [],
  });
});

test("invalid host entries are ignored with warning metadata", () => {
  const normalized = normalizeAllowListEntries(["example.com", "bad host", "https:///", "EXAMPLE.com."]);

  assert.deepEqual(normalized.entries, ["example.com"]);
  assert.equal(normalized.warnings.length, 2);
  assert.deepEqual(
    normalized.warnings.map((warning) => [warning.input, warning.reason]),
    [
      ["bad host", "invalid_host"],
      ["https:///", "parse_failed"],
    ],
  );
});

test("public suffix allow-list entries are ignored and cannot allow arbitrary child domains", () => {
  const normalized = normalizeAllowListEntries(["com", "co.uk", "example.com"]);

  assert.deepEqual(normalized.entries, ["example.com"]);
  assert.deepEqual(
    normalized.warnings.map((warning) => [warning.input, warning.reason]),
    [
      ["com", "public_suffix"],
      ["co.uk", "public_suffix"],
    ],
  );
  assert.equal(isHostAllowed("example.com", ["com"]), false);
  assert.equal(isHostAllowed("api.example.co.uk", ["co.uk"]), false);
});

test("apex allow entries match themselves, paths, and child subdomains", () => {
  const allowList = ["example.com"];

  assert.equal(isHostAllowed("example.com", allowList), true);
  assert.equal(isHostAllowed("example.com/login", allowList), true);
  assert.equal(isHostAllowed("api.example.com", allowList), true);
  assert.equal(isHostAllowed("v2.api.example.com", allowList), true);
  assert.equal(isHostAllowed("badexample.com", allowList), false);
});

test("child allow entries never allow parent domains", () => {
  const allowList = ["api.example2.com"];

  assert.equal(isHostAllowed("api.example2.com", allowList), true);
  assert.equal(isHostAllowed("v2.api.example2.com", allowList), true);
  assert.equal(isHostAllowed("example2.com", allowList), false);
  assert.equal(isHostAllowed("other.example2.com", allowList), false);
});

test("single-label non-localhost allow entries match exactly only", () => {
  const allowList = ["internal-service"];

  assert.equal(isHostAllowed("internal-service", allowList), true);
  assert.equal(isHostAllowed("internal-service:8080/path", allowList), true);
  assert.equal(isHostAllowed("api.internal-service", allowList), false);
  assert.equal(isHostAllowed("v1.api.internal-service", allowList), false);
});

test("localhost and IP allow entries match exactly", () => {
  assert.equal(isHostAllowed("localhost", ["localhost"]), true);
  assert.equal(isHostAllowed("localhost:3000/path", ["localhost"]), true);
  assert.equal(isHostAllowed("api.localhost", ["localhost"]), false);
  assert.equal(isHostAllowed("127.0.0.1", ["127.0.0.1"]), true);
  assert.equal(isHostAllowed("127.0.0.2", ["127.0.0.1"]), false);
  assert.equal(isHostAllowed("https://[2001:db8::1]/v1", ["[2001:db8::1]"]), true);
  assert.equal(isHostAllowed("2001:db8::2", ["2001:db8::1"]), false);
});

test("match results expose normalized host, matched entry, and warnings", () => {
  const result = matchAllowedHost("https://API.Example.com:443/v1", ["bad host", "example.com"]);

  assert.equal(result.allowed, true);
  assert.equal(result.host, "api.example.com");
  assert.equal(result.matchedEntry, "example.com");
  assert.equal(result.warnings.length, 1);
  assert.equal(result.warnings[0]?.input, "bad host");
});

test("an IPv6 address has one spelling, and an IPv4-mapped address is its IPv4 host", () => {
  assert.equal(normalizeHostInput("http://[::ffff:1.2.3.4]/x").host, "1.2.3.4");
  assert.equal(normalizeHostInput("::ffff:102:304").host, "1.2.3.4");
  assert.equal(normalizeHostInput("0:0:0:0:0:0:0:1").host, "::1");
  assert.equal(normalizeHostInput("2001:DB8:0:0:0:0:0:1").host, "2001:db8::1");
  assert.equal(isHostAllowed("http://[::ffff:127.0.0.1]:8080/", ["127.0.0.1"]), true);
  assert.equal(isHostAllowed("http://[::ffff:1.2.3.4]/", ["1.2.3.4"]), true);
  assert.equal(isHostAllowed("[0:0:0:0:0:0:0:1]", ["::1"]), true);
});

test("an address range entry matches the addresses inside it and nothing else", () => {
  const allowList = ["172.16.0.0/12", "2001:db8:abcd::/48"];

  assert.equal(isHostAllowed("172.17.0.1", allowList), true);
  assert.equal(isHostAllowed("http://172.31.255.254:8080/x", allowList), true);
  assert.equal(isHostAllowed("172.32.0.1", allowList), false);
  assert.equal(isHostAllowed("[2001:db8:abcd:12::1]", allowList), true);
  assert.equal(isHostAllowed("[2001:db8:abce::1]", allowList), false);
  assert.equal(isHostAllowed("http://[::ffff:172.17.0.1]/", allowList), true);
  assert.equal(isHostAllowed("example.com", allowList), false);
  assert.equal(matchAllowedHost("172.17.0.1", allowList).matchedEntry, "172.16.0.0/12");
});

test("address range entries are written with their network address and deduplicated", () => {
  const normalized = normalizeAllowListEntries(["10.1.2.3/8", "10.0.0.0/8", " 192.168.0.0/16 ", "10.0.0.1/33", "example.com/24"]);

  assert.deepEqual(normalized.entries, ["10.0.0.0/8", "192.168.0.0/16", "10.0.0.1", "example.com"]);
  assert.deepEqual(normalized.warnings, []);
});

test("a private-section public suffix is an exact entry, an ICANN suffix stays ignored", () => {
  const normalized = normalizeAllowListEntries(["s3.amazonaws.com", "github.io", "com"]);

  assert.deepEqual(normalized.entries, ["s3.amazonaws.com", "github.io"]);
  assert.deepEqual(normalized.warnings.map((warning) => warning.input), ["com"]);
  assert.equal(isHostAllowed("https://s3.amazonaws.com/bucket/key", ["s3.amazonaws.com"]), true);
  assert.equal(isHostAllowed("other-bucket.s3.amazonaws.com", ["s3.amazonaws.com"]), false);
  assert.equal(isHostAllowed("github.io", ["github.io"]), true);
  assert.equal(isHostAllowed("attacker.github.io", ["github.io"]), false);
});

test("address parsing covers both versions and the non-public ranges", () => {
  assert.deepEqual(parseIpAddress("1.2.3.4"), { version: 4, value: 16909060n });
  assert.deepEqual(parseIpAddress("::1"), { version: 6, value: 1n });
  assert.equal(parseIpAddress("example.com"), null);
  assert.equal(parseCidr("1.2.3.4"), null);
  assert.equal(parseCidr("1.2.3.4/abc"), null);
  assert.equal(parseCidr("2001:db8::/129"), null);
  assert.equal(parseCidr("2001:DB8:0:0::5/32")?.text, "2001:db8::/32");
  assert.equal(isIpInRange(parseIpAddress("1.2.3.4"), parseCidr("1.2.0.0/16")), true);
  assert.equal(isIpInRange(parseIpAddress("::1"), parseCidr("0.0.0.0/0")), false);
  for (const range of ["10.0.0.0/8", "127.0.0.1/32", "192.168.1.0/24", "0.0.0.0/0", "fe80::/64", "::1/128"]) {
    assert.equal(overlapsNonPublicRange(parseCidr(range)), true, range);
  }
  for (const range of ["1.10.16.0/20", "8.8.8.8/32", "2001:678:254::/48"]) {
    assert.equal(overlapsNonPublicRange(parseCidr(range)), false, range);
  }
});

function hostSummary(input) {
  const result = normalizeHostInput(input);

  return {
    host: result.host,
    kind: result.kind,
    warnings: result.warnings,
  };
}
