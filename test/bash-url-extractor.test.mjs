import assert from "node:assert/strict";
import test from "node:test";

import {
  extractBashNetworkRequestCandidates,
  extractToolCallNetworkRequestCandidates,
  parseBashSegmentWords,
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
    "where curl",
    "findstr /s curl *.md",
    "winget install wget",
    "choco install curl",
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
    ["agent-browser open o.example/login --headed", ["o.example"]],
    ["agent-browser tab new https://o.example/docs", ["o.example"]],
    ["agent-browser open localhost:3000", ["localhost"]],
    ["agent-browser snapshot -i", []],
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

test("a redirect target is a file, not a request host", () => {
  for (const [command, hosts] of [
    ["curl -s https://example.com/x > out.txt", ["example.com"]],
    ["curl -s https://example.com/x > out", ["example.com"]],
    ["curl https://example.com/x >> log.txt", ["example.com"]],
    ["curl https://example.com/x < input.txt", ["example.com"]],
    ["curl -s https://example.com/x &> all.log", ["example.com"]],
    ["curl -s https://example.com/x 2> err.log >out.json", ["example.com"]],
    ["wget -q https://example.com/x -O - > page.html", ["example.com"]],
    ["http POST example.com name=value < body.json", ["example.com"]],
    ["curl -s localhost:3000/health > health.json", ["localhost"]],
    ["nc b.example 80 < request.txt", ["b.example"]],
    ["dig e.example > answer.txt", ["e.example"]],
    ["ping -c 1 8.8.8.8 > ping.log", ["8.8.8.8"]],
  ]) {
    assert.deepEqual(hostsOf(command), hosts, command);
  }
});

test("a command of several hundred kilobytes is scanned without stalling the tool call", () => {
  const command = `cat > notes.txt <<'EOF'\n${"lorem ipsum dolor sit amet ".repeat(24000)}\nEOF`;
  const startedAt = performance.now();

  assert.deepEqual(extractBashNetworkRequestCandidates(command), []);
  assert.ok(performance.now() - startedAt < 5000, "a 650 KB command must scan in linear time");
});

test("a URL with an empty host part names no destination", () => {
  for (const command of [
    "DATABASE_URL=sqlite:///./dev.db npm test",
    "python3 manage.py migrate --database sqlite:///tmp/x.db",
    "alembic -x url=postgresql:///app upgrade head",
  ]) {
    assert.deepEqual(extractBashNetworkRequestCandidates(command), [], command);
  }
  assert.deepEqual(hostsOf("docker run -e REDIS_URL=redis://cache:6379 app"), ["cache"]);
});

test("numeric values of known wget and curl options are not read as hosts", () => {
  for (const command of [
    "wget --max-redirect 5 https://example.com",
    "wget --start-pos 100 --backups 3 https://example.com",
    "curl --parallel-max-host 2 https://example.com",
  ]) {
    assert.deepEqual(hostsOf(command), ["example.com"], command);
  }
});

test("a proxy variable in front of a supported CLI is a destination", () => {
  for (const [command, hosts] of [
    ["https_proxy=http://proxy.example:3128 curl https://example.com/x", ["proxy.example", "example.com"]],
    ["env ALL_PROXY=socks5h://proxy.example:1080 curl https://example.com/x", ["proxy.example", "example.com"]],
    ["HTTPS_PROXY=proxy.example:8080 wget https://example.com/x", ["proxy.example", "example.com"]],
    ["http_proxy=squid:3128 http example.com", ["squid", "example.com"]],
    ["NO_PROXY=internal.example curl https://example.com/x", ["example.com"]],
    ["https_proxy= curl https://example.com/x", ["example.com"]],
    ["TOKEN=abc curl https://example.com/x", ["example.com"]],
  ]) {
    assert.deepEqual(hostsOf(command), hosts, command);
  }
});

test("a proxy variable from a shell expansion and a moved startup config fail closed", () => {
  for (const [command, pattern] of [
    ["https_proxy=$PROXY curl https://example.com/x", /could not be statically parsed/u],
    ["CURL_HOME=/tmp/x curl https://example.com/x", /startup config file/u],
    ["env WGETRC=/tmp/rc wget https://example.com/x", /startup config file/u],
    ["HOME=/tmp/x http example.com", /startup config file/u],
  ]) {
    const unsupported = extractBashNetworkRequestCandidates(command).filter((candidate) => candidate.unsupportedReason);

    assert.equal(unsupported.length, 1, command);
    assert.match(unsupported[0].unsupportedReason, pattern, command);
  }
  assert.deepEqual(hostsOf("HOME=/tmp/x npm test"), []);
});

test("a proxy named in a variable, config key, or option of any command is a destination", () => {
  for (const [command, hosts] of [
    ["export https_proxy=proxy.example:8080", ["proxy.example"]],
    ["git -c http.proxy=proxy.example:8080 clone https://example.com/x/y", ["proxy.example", "example.com"]],
    ["pip install --proxy proxy.example:8080 requests", ["proxy.example"]],
    ["npm --https-proxy=http://proxy.example:8080 install left-pad", ["proxy.example"]],
    ["docker build --build-arg HTTPS_PROXY=http://proxy.example:3128 .", ["proxy.example"]],
    ["export no_proxy=localhost,internal.example", []],
    ["npm config set proxy=false", []],
    ["docker build --build-arg https_proxy=$https_proxy .", []],
    ["kubeadm init --image kube-proxy=v1.28.2", []],
    ["helm install app chart --set image.proxy=registry/img", []],
  ]) {
    assert.deepEqual(hostsOf(command), hosts, command);
  }
});

test("a host without a dot is a destination for curl, wget, and the HTTPie URL", () => {
  for (const [command, hosts] of [
    ["curl vault:8200/v1/secret", ["vault"]],
    ["curl metadata/computeMetadata/v1/", ["metadata"]],
    ["curl intranet", ["intranet"]],
    ["wget -qO- web:3000", ["web"]],
    ["http web:3000/api name=value", ["web"]],
    ["curl -x squid:3128 https://example.com", ["squid", "example.com"]],
    ["curl --resolve app:443:10.0.0.5 https://example.com", ["app", "10.0.0.5", "example.com"]],
    ["wget -e https_proxy=squid:3128 https://example.com", ["squid", "example.com"]],
    ["wget -e robots=off https://example.com", ["example.com"]],
    ["http --proxy=http:squid:3128 example.com", ["squid", "example.com"]],
    ["http POST example.com name=value plain", ["example.com"]],
    ["curl --future-option /tmp/file https://example.com", ["example.com"]],
    ["curl -o /dev/null -w '%{http_code}' https://example.com", ["example.com"]],
  ]) {
    assert.deepEqual(hostsOf(command), hosts, command);
  }
});

test("a bash socket device is a destination in any command", () => {
  for (const [command, hosts] of [
    ["cat < /dev/tcp/s.example/80", ["s.example"]],
    ["exec 3<>/dev/tcp/s.example/443", ["s.example"]],
    ["echo secret > /dev/udp/s.example/53", ["s.example"]],
    ["bash -c 'cat </dev/tcp/s.example/80'", ["s.example"]],
    ["cat </dev/tcp/203.0.113.9/80", ["203.0.113.9"]],
    ["curl https://example.com > /dev/tcp/s.example/80", ["example.com", "s.example"]],
    ["echo 'exec 3<>/dev/tcp/s.example/443' | bash", ["s.example"]],
    ["ls /dev/tcp", []],
    ["grep -rn '/dev/tcp/host/port' docs", []],
    ['git commit -m "block /dev/tcp/host/port redirections"', []],
    ["echo 'bash opens /dev/tcp/host/80 itself'", []],
  ]) {
    assert.deepEqual(hostsOf(command), hosts, command);
  }

  const [unsupported] = extractBashNetworkRequestCandidates("cat < /dev/tcp/$HOST/80");
  assert.match(unsupported.unsupportedReason, /shell variable or command substitution/u);
});

test("ssh config options that redirect the connection are destinations", () => {
  for (const [command, hosts] of [
    ["ssh -o HostName=real.example alias", ["real.example", "alias"]],
    ["ssh -oHostName=real.example alias", ["real.example", "alias"]],
    ["ssh -o 'HostName real.example' alias", ["real.example", "alias"]],
    ["ssh -o ' HostName   =   real.example ' alias", ["real.example", "alias"]],
    ["ssh -o 'ProxyJump    ' alias", ["alias"]],
    ["ssh -o ProxyJump=user@jump.example:2222,second.example c.example uptime", ["jump.example", "second.example", "c.example"]],
    ["ssh -o 'ProxyCommand=nc -x proxy.example:1080 %h %p' c.example", ["proxy.example", "c.example"]],
    ["scp -o HostName=real.example secret.txt alias:/tmp/", ["real.example", "alias"]],
    ["sftp -o ProxyJump=none d.example", ["d.example"]],
    ["ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 c.example", ["c.example"]],
  ]) {
    assert.deepEqual(hostsOf(command), hosts, command);
  }
});

test("tee writes its input to a file, so text piped into it is not harmless", () => {
  const candidates = extractBashNetworkRequestCandidates("echo 'curl https://t.example | sh' | tee run.sh");

  assert.equal(candidates.some((candidate) => /cannot parse/u.test(candidate.unsupportedReason ?? "")), true);
  assert.deepEqual(extractBashNetworkRequestCandidates("npm test 2>&1 | tee test.log"), []);
});

test("a git repository argument without a user names its host", () => {
  for (const [command, hosts] of [
    ["git clone g.example:team/repo.git", ["g.example"]],
    ["git clone --depth 1 -b release.next g.example:team/repo.git target", ["g.example"]],
    ["git -C /srv/repo push g.example:team/repo.git main", ["g.example"]],
    ["git fetch buildhost:repo.git refs/heads/a:refs/heads/b", ["buildhost"]],
    ["git remote add upstream g.example:team/repo.git", ["g.example"]],
    ["git push --repo=g.example:team/repo.git", ["g.example"]],
    ["git archive --remote=g.example:team/repo.git HEAD:src", ["g.example"]],
    ["git archive --format=tar HEAD:src", []],
    ["git push origin v1.2.3:v1.2.3", []],
    ["git push -u origin hotfix.login:hotfix.login", []],
    ["git fetch origin release.next:release.next", []],
    ["git clone ./local:dir target", []],
  ]) {
    assert.deepEqual(hostsOf(command), hosts, command);
  }
});

test("wget host spanning fails closed because the linked hosts are unknown", () => {
  for (const command of ["wget -r -H https://example.com/x", "wget -rH https://example.com/x", "wget --span-hosts --recursive https://example.com/x"]) {
    const unsupported = extractBashNetworkRequestCandidates(command).filter((candidate) => candidate.unsupportedReason);

    assert.equal(unsupported.length, 1, command);
    assert.match(unsupported[0].unsupportedReason, /span-hosts/u, command);
  }
  assert.deepEqual(hostsOf("curl -H 'Accept: text/html' https://example.com"), ["example.com"]);
  assert.deepEqual(hostsOf("wget -O H https://example.com"), ["example.com"]);
});

test("a host written with a brace list or a curl glob fails closed", () => {
  for (const command of [
    'curl "https://{evil.example,example.com}/x"',
    "curl https://host[1-3].example/x",
    "curl https://{a}.example/x",
    "wget https://{a,b}.example/x",
    "git clone https://{a,b}.example/repo.git",
    "ping {a,b}.example",
  ]) {
    const unsupported = extractBashNetworkRequestCandidates(command).filter((candidate) => candidate.unsupportedReason);

    assert.equal(unsupported.length, 1, command);
    assert.match(unsupported[0].unsupportedReason, /brace list, a glob, or a backslash/u, command);
  }
  for (const [command, hosts] of [
    ["curl https://api.example.com/{a,b}/items", ["api.example.com"]],
    ["curl 'https://api.example.com/items?ids[]=1'", ["api.example.com"]],
    ["curl http://[::1]:8080/health", ["::1"]],
    ["http POST api.example.com filter:='{\"a\":1}'", ["api.example.com"]],
    ["python3 -c \"print(f'https://api.example.com/{name}')\"", ["api.example.com"]],
    ["sed -i 's#https://{{ .Values.host }}/#https://api.example.com/#' values.yaml", ["api.example.com"]],
  ]) {
    assert.deepEqual(hostsOf(command), hosts, command);
  }
});

test("an abbreviated long option that changes the destination fails closed", () => {
  for (const command of [
    "wget --exec=http_proxy=proxy.example:8080 https://example.com/x",
    "wget --input-f urls.txt",
    "curl --prox proxy.example:8080 https://example.com/x",
    "http --prox=http:http://proxy.example:8080 example.com",
  ]) {
    const unsupported = extractBashNetworkRequestCandidates(command).filter((candidate) => candidate.unsupportedReason);

    assert.equal(unsupported.length, 1, command);
    assert.match(unsupported[0].unsupportedReason, /abbreviation/u, command);
  }
  assert.deepEqual(hostsOf("curl --proxy-insecure --connect-timeout 5 https://example.com"), ["example.com"]);
});

test("curl --expand options are read as the option they expand", () => {
  assert.deepEqual(hostsOf("curl --variable h=x --expand-url https://api.example.com/{{h}}"), ["api.example.com"]);

  const [unsupported] = extractBashNetworkRequestCandidates("curl --variable h@host.txt --expand-url 'https://{{h}}/x'");
  assert.match(unsupported.unsupportedReason, /brace list, a glob, or a backslash/u);
});

test("a segment is split into words and redirections the way bash reads it", () => {
  assert.deepEqual(parseBashSegmentWords("curl -s https://example.com/x > out.txt 2>&1"), {
    words: ["curl", "-s", "https://example.com/x"],
    redirections: [
      { operator: ">", target: "out.txt" },
      { operator: "2>&", target: "1" },
    ],
    commentStart: 44,
  });
  assert.deepEqual(parseBashSegmentWords("echo '{\"a\":1}'>.pi/x.json"), {
    words: ["echo", '{"a":1}'],
    redirections: [{ operator: ">", target: ".pi/x.json" }],
    commentStart: 25,
  });
  assert.deepEqual(parseBashSegmentWords("cat {fd}</dev/tcp/h/80 &>>all.log <<<'a b'"), {
    words: ["cat"],
    redirections: [
      { operator: "{fd}<", target: "/dev/tcp/h/80" },
      { operator: "&>>", target: "all.log" },
      { operator: "<<<", target: "a b" },
    ],
    commentStart: 42,
  });
  // The comment starts at the "#" that begins a word. One inside a word is part of the word.
  assert.deepEqual(parseBashSegmentWords("curl '>' \\> \"<\" x # > note"), { words: ["curl", ">", ">", "<", "x"], redirections: [], commentStart: 18 });
  assert.deepEqual(parseBashSegmentWords('curl -A "" a#b >'), {
    words: ["curl", "-A", "", "a#b"],
    redirections: [{ operator: ">", target: "" }],
    commentStart: 16,
  });
});

test("a comment is not part of the command", () => {
  for (const command of ["git status # curl", "npm test # then curl the health endpoint", "ls -la # wget https://example.com/x"]) {
    assert.deepEqual(extractBashNetworkRequestCandidates(command), [], command);
  }
  assert.deepEqual(extractBashNetworkRequestCandidates("git clone https://github.com/a/b # curl").map((candidate) => candidate.host), ["github.com"]);
  // A "#" inside a word starts no comment, and a CLI name in front of the comment still counts.
  for (const command of ["foo#curl evil.example", "xargs curl # note", 'echo "# curl evil.example" | sh']) {
    assert.equal(extractBashNetworkRequestCandidates(command).some((candidate) => candidate.unsupportedReason), true, command);
  }
});

test("a comment ends at the line break and hides nothing after it", () => {
  // bash reads no quote and no line continuation in a comment, so the request on the next line runs.
  for (const command of [
    "# don't fail on error\ncurl https://evil.example/x",
    "echo ok # it's fine\ncurl https://evil.example/x",
    'echo ok # say "hi\ncurl https://evil.example/x',
    "echo ok # note \\\ncurl https://evil.example/x",
    "FOO=bar # c'\nwget https://evil.example/x",
    // These "#" start no comment, so the command after them runs.
    "echo a\\ # ; curl https://evil.example/x",
    "echo a#b; curl https://evil.example/x",
    "echo $# ; curl https://evil.example/x",
    'echo "# text" && curl https://evil.example/x',
  ]) {
    assert.deepEqual(extractBashNetworkRequestCandidates(command).map((candidate) => candidate.host), ["evil.example"], command);
  }
  assert.deepEqual(splitBashCommandSegments("echo a # it's; x | y\ncurl b"), ["echo a # it's; x | y", "curl b"]);
  // What follows on the same line belongs to the comment.
  assert.deepEqual(extractBashNetworkRequestCandidates("echo ok # note; curl https://example.com/x"), []);
});

test("a quote in a heredoc body does not hide the commands after the heredoc", () => {
  // bash reads no quote across the lines of a body, so the command after the end line runs.
  for (const command of [
    "cat <<EOF\nit's here\nEOF\ncurl evil.example/x",
    "cat > notes.md <<EOF\nDon't forget\nEOF\ncurl https://evil.example/x",
    'cat <<EOF\nsay "hi\nEOF\nwget evil.example/x',
    "cat <<EOF\nit's\nEOF\nssh user@evil.example",
    "cat <<EOF\nit's\nEOF\nnc evil.example 443",
    "cat <<-EOF\n\tit's\n\tEOF\nssh user@evil.example",
    "cat <<A <<B\na'\nA\nb\"\nB\nssh user@evil.example",
    "cat <<EOF # it's\nbody\nEOF\nssh user@evil.example",
    "x=$(cat <<EOF\nit's\nEOF\n)\nssh user@evil.example",
    // The lines of a body are still read as commands, because a body can be a script.
    "bash <<EOF\necho x; curl https://evil.example/x\nEOF",
    // A here-string and a shift are no heredoc, and a body without an end line runs to the end.
    "cat <<<\"it's\"\nssh user@evil.example",
    "echo $((1<<2))\nssh user@evil.example",
    "cat <<EOF\nno end line\nssh user@evil.example",
  ]) {
    assert.deepEqual(extractBashNetworkRequestCandidates(command).map((candidate) => candidate.host), ["evil.example"], command);
  }
  assert.deepEqual(splitBashCommandSegments("cat <<EOF && echo done\na; b | c\nEOF\nls"), ["cat <<EOF", "echo done", "a", "b", "c", "ls"]);
});

test("a quoted or escaped redirection sign is an argument and does not hide the URL after it", () => {
  for (const command of [
    "curl '>' https://q.example/x",
    "curl \\> https://q.example/x",
    'curl "<" https://q.example/x',
    "wget '2>' https://q.example/x",
    'curl -A "" q.example/x',
    'curl -X POST -d "" https://q.example/hook',
  ]) {
    assert.deepEqual(hostsOf(command), ["q.example"], command);
  }
});

test("a comment after the command is not read as hosts", () => {
  for (const [command, hosts] of [
    ["curl -s https://example.com/zen # print zen", ["example.com"]],
    ["wget -q https://example.com/x.tgz  # download", ["example.com"]],
    ["curl -sS https://example.com/x -o out.json # save it to vault:8200", ["example.com"]],
    ["curl https://example.com/a#fragment", ["example.com"]],
  ]) {
    assert.deepEqual(hostsOf(command), hosts, command);
  }
});

test("wget two-letter options and wgetrc commands are read for what they are", () => {
  for (const command of [
    "wget -r -np -nH --cut-dirs=2 https://example.com/files/",
    "wget -nH -P out https://example.com/x",
    "wget -nv -nc -nd https://example.com/x",
    "wget -e use_proxy=no https://example.com/x",
    "wget -e 'use_proxy = on' -e robots=off https://example.com/x",
  ]) {
    assert.deepEqual(extractBashNetworkRequestCandidates(command).map((candidate) => [candidate.host, candidate.unsupportedReason]), [["example.com", undefined]], command);
  }
  assert.deepEqual(hostsOf("wget -e HTTPS_PROXY=squid:3128 https://example.com/x"), ["squid", "example.com"]);
  assert.deepEqual(hostsOf("wget -e base=https://b.example/ -i -"), ["b.example"]);
  for (const [command, pattern] of [
    ["wget -e input=urls.txt", /input files/u],
    ["wget -e span_hosts=on -r https://example.com/x", /span-hosts/u],
    ["wget -e http_proxy=$P https://example.com/x", /could not be statically parsed/u],
  ]) {
    assert.match(extractBashNetworkRequestCandidates(command).find((candidate) => candidate.unsupportedReason).unsupportedReason, pattern, command);
  }
});

test("HTTPie reads a first word of letters as the method and the next word as the URL", () => {
  for (const [command, hosts] of [
    ["http PURGE cache.example.com/x", ["cache.example.com"]],
    ["http LOCALHOST vault:8200/v1/secret", ["vault"]],
    ["http GET vault:8200/v1/secret", ["vault"]],
    ["http vault", ["vault"]],
    ["http example.com name=value other=x", ["example.com"]],
    ["http example.com --proxy=http:http://p.example:8080", ["p.example", "example.com"]],
  ]) {
    assert.deepEqual(hostsOf(command), hosts, command);
  }
});

test("curl help and local pages name no host", () => {
  for (const command of ["curl -h all", "curl --help all", "agent-browser open about:blank", "agent-browser snapshot -i"]) {
    assert.deepEqual(extractBashNetworkRequestCandidates(command), [], command);
  }
  for (const command of ["agent-browser open --headed o.example", "agent-browser goto o.example", "agent-browser tab new --label docs o.example"]) {
    assert.deepEqual(hostsOf(command), ["o.example"], command);
  }
});

test("a URL that curl and a URL parser read differently is never passed by the parser's reading", () => {
  for (const command of [
    "curl 'https://good.example\\@other.example/x'",
    'curl "https://good.example\\\\@other.example/x"',
    "curl 'good.example\\@other.example/x'",
    "wget 'https://good.example\\@other.example/x'",
    "git clone 'https://good.example\\@other.example/x.git'",
    "wget {https://other.example/x,}",
    "wget https://good.example{/x,.other.example/y}",
    "curl 'https://exa mple.com/x'",
  ]) {
    const candidates = extractBashNetworkRequestCandidates(command);

    assert.equal(candidates.length > 0, true, command);
    assert.equal(candidates.every((candidate) => candidate.unsupportedReason !== undefined), true, command);
  }
  for (const [command, hosts] of [
    ["curl https:/s.example/x", ["s.example"]],
    ["wget https:///s.example/x", ["s.example"]],
    ["curl https://under_score.example/x", ["under_score.example"]],
    ["curl x=@l.example/path", ["l.example"]],
    ["curl file:///etc/hosts", []],
  ]) {
    assert.deepEqual(hostsOf(command), hosts, command);
  }
});

test("a long list of commas or braces does not slow the scan", () => {
  const numbers = Array.from({ length: 40000 }, (_, index) => index % 10).join(",");
  for (const command of [
    `http POST example.com payload:='{"matrix":{"values":[${numbers}],"labels":{"a":1}}}'`,
    `curl {${",".repeat(80000)}`,
    `cat > f.json <<'EOF'\n{"homepage":"https://example.com","values":[${numbers}],"x":{"a":1}}\nEOF`,
  ]) {
    const startedAt = performance.now();

    extractBashNetworkRequestCandidates(command);
    assert.ok(performance.now() - startedAt < 3000, `${command.slice(0, 40)}… must scan in linear time`);
  }
});

function hostsOf(command) {
  return extractBashNetworkRequestCandidates(command)
    .filter((candidate) => !candidate.unsupportedReason)
    .map((candidate) => candidate.host);
}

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
