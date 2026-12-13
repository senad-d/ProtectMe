import assert from "node:assert/strict";
import test from "node:test";

import {
  extractBashNetworkRequestCandidates,
  extractToolCallNetworkRequestCandidates,
  splitBashCommandSegments,
  tokenizeBashSegment,
} from "../src/policy/index.ts";

test("curl request command produces a URL candidate", () => {
  assert.deepEqual(candidateSummary("curl https://example.com"), [
    {
      cli: "curl",
      rawTarget: "https://example.com",
      host: "example.com",
      segmentIndex: 0,
    },
  ]);
});

test("wget request command produces a URL candidate", () => {
  assert.deepEqual(candidateSummary("wget https://example.com/file"), [
    {
      cli: "wget",
      rawTarget: "https://example.com/file",
      host: "example.com",
      segmentIndex: 0,
    },
  ]);
});

test("httpie request command produces a URL candidate after method", () => {
  assert.deepEqual(candidateSummary("http GET https://api.example.com/v1"), [
    {
      cli: "http",
      rawTarget: "https://api.example.com/v1",
      host: "api.example.com",
      segmentIndex: 0,
    },
  ]);
});

test("https httpie shorthand produces a URL candidate", () => {
  assert.deepEqual(candidateSummary("https POST api.example.com/v1 name=value"), [
    {
      cli: "https",
      rawTarget: "api.example.com/v1",
      host: "api.example.com",
      segmentIndex: 0,
    },
  ]);
});

test("raw URL literals without a supported network CLI are ignored", () => {
  assert.deepEqual(candidateSummary("echo https://example.com"), []);
  assert.deepEqual(candidateSummary("printf '%s' https://example.com"), []);
});

test("file and content tool inputs are never parsed", () => {
  const input = { command: "curl https://example.com", content: "curl https://example.com" };

  assert.deepEqual(extractToolCallNetworkRequestCandidates("write", input), []);
  assert.deepEqual(extractToolCallNetworkRequestCandidates("edit", input), []);
  assert.deepEqual(extractToolCallNetworkRequestCandidates("read", input), []);
  assert.deepEqual(candidateSummaryForTool("bash", input), [
    {
      cli: "curl",
      rawTarget: "https://example.com",
      host: "example.com",
      segmentIndex: 0,
    },
  ]);
});

test("curl and wget flags skip non-URL flag values", () => {
  assert.deepEqual(candidateSummary("curl -H 'Accept: application/json' -o out.json --url https://api.example.com/v1"), [
    {
      cli: "curl",
      rawTarget: "https://api.example.com/v1",
      host: "api.example.com",
      segmentIndex: 0,
    },
  ]);
  assert.deepEqual(candidateSummary("wget --header='Accept: application/json' -O out.html https://example.com/file"), [
    {
      cli: "wget",
      rawTarget: "https://example.com/file",
      host: "example.com",
      segmentIndex: 0,
    },
  ]);
});

test("supported request CLIs are detected through approved non-network wrappers", () => {
  const cases = [
    ["sudo -u root curl https://sudo.example.com", "sudo.example.com"],
    ["env TOKEN=1 curl https://env.example.com", "env.example.com"],
    ["time curl https://time.example.com", "time.example.com"],
    ["timeout 5 curl https://timeout.example.com", "timeout.example.com"],
    ["nice -n 5 curl https://nice.example.com", "nice.example.com"],
    ["sudo -E env TOKEN=1 timeout --foreground 5 nice -n 1 curl https://stacked.example.com", "stacked.example.com"],
  ];

  for (const [command, host] of cases) {
    assert.deepEqual(candidateSummary(command), [
      {
        cli: "curl",
        rawTarget: `https://${host}`,
        host,
        segmentIndex: 0,
      },
    ]);
  }
});

test("network-affecting option values produce guarded candidates", () => {
  assert.deepEqual(candidateSummary("curl --proxy http://proxy.example.com:8080 https://target.example.com"), [
    {
      cli: "curl",
      rawTarget: "http://proxy.example.com:8080",
      host: "proxy.example.com",
      segmentIndex: 0,
    },
    {
      cli: "curl",
      rawTarget: "https://target.example.com",
      host: "target.example.com",
      segmentIndex: 0,
    },
  ]);
  assert.deepEqual(candidateSummary("curl --resolve api.example.com:443:203.0.113.10 https://api.example.com"), [
    {
      cli: "curl",
      rawTarget: "api.example.com",
      host: "api.example.com",
      segmentIndex: 0,
    },
    {
      cli: "curl",
      rawTarget: "203.0.113.10",
      host: "203.0.113.10",
      segmentIndex: 0,
    },
    {
      cli: "curl",
      rawTarget: "https://api.example.com",
      host: "api.example.com",
      segmentIndex: 0,
    },
  ]);
  assert.deepEqual(candidateSummary("http --proxy=http:http://proxy.example.com GET https://api.example.com"), [
    {
      cli: "http",
      rawTarget: "http://proxy.example.com",
      host: "proxy.example.com",
      segmentIndex: 0,
    },
    {
      cli: "http",
      rawTarget: "https://api.example.com",
      host: "api.example.com",
      segmentIndex: 0,
    },
  ]);
  assert.deepEqual(candidateSummary("wget -e http_proxy=http://proxy.example.com https://target.example.com"), [
    {
      cli: "wget",
      rawTarget: "http://proxy.example.com",
      host: "proxy.example.com",
      segmentIndex: 0,
    },
    {
      cli: "wget",
      rawTarget: "https://target.example.com",
      host: "target.example.com",
      segmentIndex: 0,
    },
  ]);
});

test("static config and input-file option sources fail closed as unsupported candidates", () => {
  assert.deepEqual(candidateSummary("curl --config .curlrc https://allowed.example.com"), [
    {
      cli: "curl",
      rawTarget: "--config .curlrc",
      host: "unsupported static network option",
      segmentIndex: 0,
      unsupportedReason: "curl config files can contain additional URLs or network options that ProtectMe cannot inspect safely.",
    },
    {
      cli: "curl",
      rawTarget: "https://allowed.example.com",
      host: "allowed.example.com",
      segmentIndex: 0,
    },
  ]);
  assert.deepEqual(candidateSummary("wget --input-file urls.txt"), [
    {
      cli: "wget",
      rawTarget: "--input-file urls.txt",
      host: "unsupported static network option",
      segmentIndex: 0,
      unsupportedReason: "wget input files can contain additional URLs that ProtectMe cannot inspect safely.",
    },
  ]);
});

test("quoted URLs and shell segments are parsed without executing shell code", () => {
  assert.deepEqual(candidateSummary("echo 'a;b|c https://ignored.example' && curl \"https://Quoted.Example.com/a path\""), [
    {
      cli: "curl",
      rawTarget: "https://Quoted.Example.com/a path",
      host: "quoted.example.com",
      segmentIndex: 1,
    },
  ]);
});

test("a supported CLI behind an unlisted wrapper or inside a quoted command fails closed as unsupported", () => {
  const url = "http://blocked.example/x";

  for (const command of [
    `echo ${url} | xargs curl`,
    `xargs -n 1 curl ${url}`,
    `echo 'curl ${url}' | sh`,
    `printf 'curl ${url}' | sudo -s`,
    `cat <<< 'curl ${url}' | bash`,
    `echo 'curl ${url}' > x.sh; bash x.sh`,
    `alias c=curl`,
    `C=curl`,
    `find . -name x -exec curl ${url} \\;`,
    `ls \`curl ${url}\``,
    `rg --pre curl pattern`,
    `sort --compress-program curl big.txt`,
    `echo 'curl ${url}' | awk '{ system($0) }'`,
    `echo 'curl ${url}' | at now`,
    `echo 'curl ${url}' | sed 's/x/y/e'`,
    `sh <(echo 'curl ${url}')`,
    `echo 'curl ${url}' > pipe`,
    `bash -c "echo 'curl ${url}'" | sh`,
    `bash -c "echo 'curl ${url}'" > x.sh`,
    `trap 'curl ${url}' EXIT`,
    `PROMPT_COMMAND='curl ${url}'`,
    `man -P curl ls`,
    `git -c alias.x='!curl ${url}' x`,
    `npm exec curl ${url}`,
    `bash -o pipefail -c 'true' curl ${url}`,
    `runuser -l bob curl ${url}`,
    `runuser bob -lc 'curl ${url}'`,
    `stdbuf -o curl ${url}`,
    `taskset curl ${url}`,
    `strace -f curl ${url}`,
  ]) {
    const uninspected = extractBashNetworkRequestCandidates(command).filter((candidate) => /cannot parse/u.test(candidate.unsupportedReason ?? ""));

    assert.equal(uninspected.length, 1, command);
    assert.equal(uninspected[0].host, "unsupported static network option", command);
  }
});

test("requests inside groups, substitutions, and compound statements are inspected by host", () => {
  const url = "http://blocked.example/x";

  for (const command of [
    `(curl ${url})`,
    `{ curl ${url}; }`,
    `if true; then curl ${url}; fi`,
    `if curl ${url}; then echo up; fi`,
    `if false; then :; elif curl ${url}; then :; else :; fi`,
    `if false; then :; else curl ${url}; fi`,
    `while :; do curl ${url}; break; done`,
    `while ! curl ${url}; do sleep 1; done`,
    `until curl ${url}; do sleep 1; done`,
    `case x in x) curl ${url};; esac`,
    `f() { curl ${url}; }`,
    `echo $(/usr/bin/curl ${url})`,
    `X=$(curl ${url})`,
    `cat <(curl ${url})`,
    `(cu""rl ${url})`,
    `(http GET ${url})`,
    `true & curl ${url}`,
    `curl ${url} &`,
  ]) {
    assert.deepEqual(
      extractBashNetworkRequestCandidates(command).map((candidate) => candidate.host),
      ["blocked.example"],
      command,
    );
  }
});

test("requests behind transparent wrappers are inspected by host", () => {
  const url = "http://blocked.example/x";

  for (const command of [
    `nohup curl ${url}`,
    `nohup -- curl ${url}`,
    `/usr/bin/nohup /usr/bin/curl ${url}`,
    `setsid -f curl ${url}`,
    `stdbuf -oL curl ${url}`,
    `stdbuf -o L -e0 --input=0 curl ${url}`,
    `taskset -c 0 curl ${url}`,
    `taskset 0x3 curl ${url}`,
    `chrt 0 curl ${url}`,
    `chrt -f 10 curl ${url}`,
    `ionice -c 2 -n7 curl ${url}`,
    `unshare -r curl ${url}`,
    `unshare --fork --map-user 1000 --setuid=0 curl ${url}`,
    `doas -u root curl ${url}`,
    `runuser -u bob -- curl ${url}`,
    `runuser -u bob curl -c jar.txt ${url}`,
    `runuser -l bob -c 'curl ${url}'`,
    `runuser bob --command='curl ${url}'`,
    `systemd-run --user --pipe curl ${url}`,
    `systemd-run -p MemoryMax=1G --unit job -t curl ${url}`,
    `watch -n 1 'curl ${url}'`,
    `watch -d --interval=5 curl -s ${url}`,
    `watch "true && (curl ${url})"`,
    `sudo nohup nice -n 5 stdbuf -oL curl ${url}`,
    `if nohup curl ${url}; then :; fi`,
    `nohup https blocked.example`,
    `nohup wget ${url}`,
    `bash -c "wget ${url}"`,
    `sh -c 'curl ${url}'`,
    `/bin/zsh -lc 'curl ${url}'`,
    `bash -eo pipefail -c 'curl ${url}' arg0`,
    `bash --norc -c -- 'curl ${url}'`,
    `sudo sh -c 'cd /tmp && curl ${url}'`,
    `eval "curl ${url}"`,
    `eval curl ${url}`,
    `bash -c "sh -c 'eval curl ${url}'"`,
  ]) {
    assert.deepEqual(
      extractBashNetworkRequestCandidates(command).map((candidate) => candidate.host),
      ["blocked.example"],
      command,
    );
  }
});

test("wrapper commands that run no supported CLI produce no candidates", () => {
  for (const command of ["nohup ./server.sh", "watch -n 2 ls -la", "stdbuf -oL tail -f app.log", "taskset -p 1234", "runuser -u bob -- ls", "nohup"]) {
    assert.deepEqual(extractBashNetworkRequestCandidates(command), [], command);
  }
});

test("a shell expansion host stays unsupported inside a watch command string", () => {
  const [candidate] = extractBashNetworkRequestCandidates("watch -n 1 'curl \"$URL\"'");

  assert.match(candidate.unsupportedReason, /shell variable or command substitution/u);
});

test("a command name hidden behind an expansion or glob fails closed as unsupported", () => {
  const url = "http://blocked.example/x";

  for (const command of [
    `C=cu; \${C}rl ${url}`,
    `$CMD ${url}`,
    `"$CMD" ${url}`,
    `$(echo curl) ${url}`,
    `\`echo cu\`rl ${url}`,
    `cu{r,}l ${url}`,
    `/usr/bin/c*l ${url}`,
    `/usr/bin/cur? ${url}`,
    `$'cu\\x72l' ${url}`,
    `sudo $TOOL ${url}`,
  ]) {
    const hidden = extractBashNetworkRequestCandidates(command).filter((candidate) =>
      /cannot tell which program runs/u.test(candidate.unsupportedReason ?? ""),
    );

    assert.equal(hidden.length, 1, command);
  }
});

test("a literal command name after an expanded directory is not treated as hidden", () => {
  for (const command of ["$HOME/bin/tool --flag", '"$VIRTUAL_ENV/bin/python" script.py', "[ -f \"$FILE\" ]", "[[ $A == b ]]", "./run.sh *.txt"]) {
    assert.deepEqual(extractBashNetworkRequestCandidates(command), [], command);
  }
  assert.deepEqual(
    extractBashNetworkRequestCandidates("$HOME/bin/curl http://blocked.example/x").map((candidate) => candidate.host),
    ["blocked.example"],
  );
});

test("commands that never run their arguments may mention a supported CLI", () => {
  for (const command of [
    "grep -rn http src",
    "rg curl docs/",
    "which curl",
    "command -v wget",
    "type curl",
    "man curl",
    "ls /usr/bin/curl",
    "cat docs/http",
    "echo 'use curl here'",
    'printf "%s\\n" curl',
    "brew install wget",
    "sudo apt-get install -y curl",
    "npm install http",
    "go doc net/http",
    'git commit -m "fix curl call"',
    "git log --grep curl",
    "if which curl; then echo found; fi",
    "[ -x /usr/bin/curl ] && echo yes",
    "grep -rn curl src | sort | uniq -c | head -5",
    'git commit -m "fix curl call" && git push',
    "bash -c 'grep -rn http src'",
  ]) {
    assert.deepEqual(extractBashNetworkRequestCandidates(command), [], command);
  }
});

test("a URL or IP address in any command is a destination", () => {
  for (const [command, hosts] of [
    ["git clone https://github.com/example/repo.git", ["github.com"]],
    ["git clone git@gitlab.example:team/repo.git", ["gitlab.example"]],
    ["python3 -c \"import urllib.request as u; u.urlopen('https://a.example/x')\"", ["a.example"]],
    ['node -e "fetch(\'https://a.example/x\').then(() => fetch(\'http://b.example\'))"', ["a.example", "b.example"]],
    ["pip install https://g.example/pkg.whl", ["g.example"]],
    ["wscat -c wss://l.example/socket", ["l.example"]],
    ["U=https://f.example/x", ["f.example"]],
    ["echo https://h.example > links.txt", ["h.example"]],
    ["echo https://h.example | tee links.txt | sh", ["h.example"]],
    ["python3 probe.py 203.0.113.7 8080", ["203.0.113.7"]],
    ["sudo docker run --add-host db:198.51.100.4 image", ["198.51.100.4"]],
    ["python3 app.py --url https://api.example.com/$VERSION/items", ["api.example.com"]],
  ]) {
    assert.deepEqual(
      extractBashNetworkRequestCandidates(command).map((candidate) => candidate.host),
      hosts,
      command,
    );
  }
});

test("networking tools name their host by position", () => {
  for (const [command, hosts] of [
    ["nc b.example 80", ["b.example"]],
    ["nc -w 3 b.example 80", ["b.example"]],
    ["ssh -p 22 deploy@c.example ls file.txt", ["c.example"]],
    ["ssh myalias", ["myalias"]],
    ["scp out.tar.gz user@d.example:/tmp/", ["d.example"]],
    ["rsync -av ./dist/ web:/var/www", ["web"]],
    ["sftp user@d.example", ["d.example"]],
    ["telnet k.example 25", ["k.example"]],
    ["ping -c 3 8.8.8.8", ["8.8.8.8"]],
    ["dig @1.1.1.1 e.example MX", ["1.1.1.1", "e.example"]],
    ["timeout 5 nmap -p 80 10.0.0.5", ["10.0.0.5"]],
    ["socat - TCP:i.example:443", ["i.example"]],
    ["nmap -oN out.txt m.example", ["m.example"]],
    ["nmap -sS -Pn -p 1-1024 -oA scans/run1 --script http-title -iL targets.txt m.example", ["m.example"]],
    ["nmap -sT m.example", ["m.example"]],
    ["nmap --proxies socks4://p.example:1080 --dns-servers n.example m.example", ["p.example", "n.example", "m.example"]],
    ["ssh -oStrictHostKeyChecking=no c.example", ["c.example"]],
    ["ssh -vvi ~/.ssh/id.pem -o ConnectTimeout=5 c.example uptime", ["c.example"]],
    ["ssh -J jump.example,second.example c.example", ["jump.example", "second.example", "c.example"]],
    ["scp -i key.pem -P 2222 out.tar.gz user@d.example:/tmp/", ["d.example"]],
    ["nc -x proxy.example:1080 b.example 80", ["proxy.example", "b.example"]],
    ["ncat --output session.log --ssl-cert cert.pem b.example 443", ["b.example"]],
    ["whois -h whois.example q.example", ["whois.example", "q.example"]],
    ["mtr --report-cycles 5 --filename hops.txt r.example", ["r.example"]],
    ["traceroute -w 2 --max-hops 20 r.example", ["r.example"]],
    ["dig -f queries.txt +short e.example", ["e.example"]],
    ["openssl s_client -connect j.example:443", ["j.example"]],
  ]) {
    assert.deepEqual(
      extractBashNetworkRequestCandidates(command).map((candidate) => candidate.host),
      hosts,
      command,
    );
  }
});

test("local path schemes such as Godot's res:// and user:// name no destination", () => {
  for (const [command, hosts] of [
    ['sed -i \'s|path=.*|path="res://assets/dungeon/wall.gltf"|\' export_presets.cfg && unshare -Urn godot --headless --import', []],
    ["godot --headless --script res://tools/build.gd -- user://saves/slot1.json", []],
    ['sed -i \'s|"res://assets/a.gltf"|"https://cdn.example/a.gltf"|\' export_presets.cfg', ["cdn.example"]],
    ["git clone weird+ssh://w.example/x", ["w.example"]],
    ["curl foo://evil.example/x", ["evil.example"]],
  ]) {
    assert.deepEqual(
      extractBashNetworkRequestCandidates(command).map((candidate) => candidate.host),
      hosts,
      command,
    );
  }
});

test("reserved .test, .invalid, and .localhost names are checked in both generic and request commands", () => {
  for (const [command, hosts] of [
    ["docker build --build-arg SITE_ORIGIN=https://site.test .", ["site.test"]],
    ["ssh box.localhost", ["box.localhost"]],
    ["git clone https://repo.invalid/project", ["repo.invalid"]],
    ["curl https://site.test", ["site.test"]],
  ]) {
    assert.deepEqual(
      extractBashNetworkRequestCandidates(command).map((candidate) => candidate.host),
      hosts,
      command,
    );
  }
});

test("a destination written with a shell expansion fails closed as unsupported", () => {
  for (const command of ["ssh $HOST", "nc $TARGET 80", "git clone https://$HOST/repo.git", "python3 app.py --url https://$HOST/api", 'node -e "fetch(`https://${H}/x`)"']) {
    const unsupported = extractBashNetworkRequestCandidates(command).filter((candidate) => candidate.unsupportedReason);

    assert.equal(unsupported.length, 1, command);
    assert.match(unsupported[0].unsupportedReason, /shell variable or command substitution/u, command);
  }
});

test("commands without a destination produce no candidates", () => {
  for (const command of [
    "nc -l 8080",
    "scp a.txt b.txt",
    "pip install requests==2.31.0",
    "open file:///tmp/x.html",
    "python3 -m http.server --bind 0.0.0.0",
    "npm test",
    "ls -la src/index.ts",
    "node build.js --out dist/app.min.js",
    'git commit -m "see https://docs.example/page"',
    'grep -rn "https://api.example" src',
    "cat notes.md | grep 10.0.0.1",
  ]) {
    assert.deepEqual(extractBashNetworkRequestCandidates(command), [], command);
  }
});

test("redirections with an ampersand do not split the command", () => {
  assert.deepEqual(splitBashCommandSegments("curl https://example.com 2>&1 >&2 &> log"), ["curl https://example.com 2>&1 >&2 &> log"]);
  assert.deepEqual(splitBashCommandSegments("sleep 1 & curl https://example.com"), ["sleep 1", "curl https://example.com"]);
});

test("a target whose host comes from a shell expansion fails closed as unsupported", () => {
  for (const command of [
    'curl "$u"',
    "curl $URL",
    "curl https://$HOST/path",
    "curl ${BASE}/x",
    "curl $(cat url.txt)",
    'curl "$(cat url.txt)"',
    "curl https://user:$PASS@example.com",
    "wget $URL",
    "http POST $URL",
    'for u in http://blocked.example/x; do curl "$u"; done',
  ]) {
    const unsupported = extractBashNetworkRequestCandidates(command).filter((candidate) => candidate.unsupportedReason);

    assert.equal(unsupported.length, 1, command);
    assert.match(unsupported[0].unsupportedReason, /shell variable or command substitution/u, command);
  }
});

test("a shell expansion after a literal host keeps the host inspectable", () => {
  for (const [command, host] of [
    ['curl "https://api.example.com/repos/$OWNER/$REPO"', "api.example.com"],
    ["curl https://api.example.com/$(date +%s)", "api.example.com"],
    ["curl https://api.example.com:$PORT/x", "api.example.com"],
    ["curl localhost:$PORT/health", "localhost"],
    ['curl -H "Authorization: Bearer $TOKEN" -o $OUT https://api.example.com', "api.example.com"],
    ["http POST api.example.com Authorization:$TOKEN name=$VALUE", "api.example.com"],
  ]) {
    assert.deepEqual(
      extractBashNetworkRequestCandidates(command).map((candidate) => candidate.host),
      [host],
      command,
    );
  }
});

test("words that only contain a supported CLI name are not treated as uninspected requests", () => {
  for (const command of [
    "git config http.sslVerify true",
    "npx http-server ./public",
    "cat ~/.curlrc",
    "pkg-config --libs libcurl",
    "curl-config --version",
    "ls src/http/",
    "echo https://example.com",
  ]) {
    assert.deepEqual(extractBashNetworkRequestCandidates(command), [], command);
  }
});

test("an uninspected segment is truncated in the reported target", () => {
  const [candidate] = extractBashNetworkRequestCandidates(`strace -f curl http://blocked.example/${"a".repeat(200)}`);

  assert.equal(candidate.rawTarget.length, 81);
  assert.equal(candidate.rawTarget.endsWith("…"), true);
});

test("multiple command segments and pipes are inspected independently", () => {
  assert.deepEqual(candidateSummary("curl https://one.example; echo https://ignored.example | wget https://two.example/file"), [
    {
      cli: "curl",
      rawTarget: "https://one.example",
      host: "one.example",
      segmentIndex: 0,
    },
    {
      cli: "command",
      rawTarget: "https://ignored.example",
      host: "ignored.example",
      segmentIndex: 1,
    },
    {
      cli: "wget",
      rawTarget: "https://two.example/file",
      host: "two.example",
      segmentIndex: 2,
    },
  ]);
});

test("tokenizer respects quotes and segment splitting respects quoted separators", () => {
  assert.deepEqual(splitBashCommandSegments("echo 'a;b|c' && curl https://example.com"), [
    "echo 'a;b|c'",
    "curl https://example.com",
  ]);
  assert.deepEqual(tokenizeBashSegment("curl -H 'Accept: application/json' \"https://example.com/a b\""), [
    "curl",
    "-H",
    "Accept: application/json",
    "https://example.com/a b",
  ]);
});

test("curl and wget option values are never parsed as request hosts", () => {
  assert.deepEqual(candidateSummary("curl --fail --location --retry 2 https://sh.rustup.rs -o $TMPDIR/rustup-init.sh"), [
    { cli: "curl", rawTarget: "https://sh.rustup.rs", host: "sh.rustup.rs", segmentIndex: 0 },
  ]);
  assert.deepEqual(candidateSummary("curl -C - -r 0-99 -w '%{http_code}' --max-redirs 3 https://example.com"), [
    { cli: "curl", rawTarget: "https://example.com", host: "example.com", segmentIndex: 0 },
  ]);
  assert.deepEqual(candidateSummary("wget -t 3 -w 1 --tries 2 --timeout 5 https://example.com"), [
    { cli: "wget", rawTarget: "https://example.com", host: "example.com", segmentIndex: 0 },
  ]);
});

test("unknown option followed by a bare number blocks as unsupported instead of an IPv4 shorthand host", () => {
  const candidates = extractBashNetworkRequestCandidates("curl --future-flag 2 https://example.com");

  assert.equal(candidates.length, 2);
  assert.equal(candidates[0].rawTarget, "2");
  assert.equal(candidates[0].host, "unsupported static network option");
  assert.match(candidates[0].unsupportedReason, /bare number/u);
  assert.equal(candidates[1].host, "example.com");
  assert.equal(candidates.some((candidate) => candidate.host === "0.0.0.2"), false);
});

test("flags without values do not hide the following URL", () => {
  for (const command of [
    "curl -O https://example.com/file",
    "wget --page-requisites https://example.com",
    "wget -h https://example.com",
    "http --form https://example.com a=b",
    "http --chunked https://example.com",
    "http -c https://example.com",
  ]) {
    assert.deepEqual(
      extractBashNetworkRequestCandidates(command).map((candidate) => candidate.host),
      ["example.com"],
      command,
    );
  }
});

function candidateSummary(command) {
  return extractBashNetworkRequestCandidates(command).map(toSummary);
}

function candidateSummaryForTool(toolName, input) {
  return extractToolCallNetworkRequestCandidates(toolName, input).map(toSummary);
}

function toSummary(candidate) {
  const summary = {
    cli: candidate.cli,
    rawTarget: candidate.rawTarget,
    host: candidate.host,
    segmentIndex: candidate.segmentIndex,
  };

  if (candidate.unsupportedReason) summary.unsupportedReason = candidate.unsupportedReason;

  return summary;
}
