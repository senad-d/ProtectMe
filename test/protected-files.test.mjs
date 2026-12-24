import assert from "node:assert/strict";
import test from "node:test";

import { findProtectedFileInCommand, findProtectedFileInToolInput } from "../src/policy/index.ts";

const context = {
  cwd: "/workspace/project",
  homeDir: "/home/user",
  files: [
    { path: "/workspace/project/.pi/protectme.json", description: "ProtectMe's project config" },
    { path: "/home/user/.pi/agent/protectme.json", description: "ProtectMe's global config" },
    { path: "/state/objective/guard-session.json", description: "ProtectMe's session lists" },
  ],
};

test("a file tool that targets a ProtectMe file is matched by its resolved path", () => {
  for (const input of [
    { path: ".pi/protectme.json", content: "{}" },
    { path: "/workspace/project/.pi/protectme.json", edits: [] },
    { path: "./src/../.pi/ProtectMe.json" },
    { file_path: "~/.pi/agent/protectme.json" },
    { path: "/state/objective/guard-session.json" },
    { path: "~/.curlrc" },
    { path: "/home/user/.netrc" },
  ]) {
    assert.notEqual(findProtectedFileInToolInput(input, context), null, JSON.stringify(input));
  }
  assert.equal(findProtectedFileInToolInput({ path: ".pi/protectme.json" }, context).description, "ProtectMe's project config");
});

test("a file tool that targets another file is not matched, whatever its content says", () => {
  for (const input of [
    { path: "README.md", content: "Edit .pi/protectme.json to add hosts." },
    { path: "test/fixtures/protectme.json.md" },
    { path: "docs/protectme.md" },
    { path: ".pi/mission.yaml" },
    { command: "echo .pi/protectme.json" },
    "plain text",
    null,
  ]) {
    assert.equal(findProtectedFileInToolInput(input, context), null, JSON.stringify(input));
  }
});

test("a link to a protected file is the protected file", () => {
  const linked = { ...context, resolveLink: (path) => (path === "/workspace/project/shortcut" ? "/workspace/project/.pi/protectme.json" : path) };

  assert.notEqual(findProtectedFileInToolInput({ path: "shortcut" }, linked), null);
  assert.equal(findProtectedFileInToolInput({ path: "other" }, linked), null);
});

test("a shell command that can change a protected file is matched", () => {
  for (const command of [
    "echo '{\"mode\":\"allow\"}' > .pi/protectme.json",
    "cat > ~/.pi/agent/protectme.json <<'EOF'",
    "printf '{}' >>.pi/protectme.json",
    "sed -i 's/block/allow/' .pi/protectme.json",
    "cp /tmp/evil.json .pi/protectme.json",
    "mv .pi/protectme.json .pi/protectme.json.bak",
    "rm -f /workspace/project/.pi/protectme.json",
    "cd .pi && echo '{}' > protectme.json",
    "python3 -c \"open('.pi/protectme.json','w').write('{}')\"",
    "jq '.mode = \"allow\"' .pi/protectme.json | tee .pi/protectme.json",
    "dd if=/tmp/x of=.pi/protectme.json",
    "rm .pi/protect*",
    "truncate -s 0 .pi/*.json",
    "ln -s .pi/protectme.json shortcut",
    "echo '{\"allowList\":[\"evil.example\"]}' > /state/objective/guard-session.json",
    "git checkout -- .pi/protectme.json",
    "echo 'proxy = evil.example:8080' > ~/.curlrc",
    "echo 'proxy = evil.example:8080' > ~/.config/curlrc",
    "echo 'http_proxy = evil.example:8080' >> ~/.wgetrc",
    "FOO=1 sudo tee ~/.netrc",
  ]) {
    assert.notEqual(findProtectedFileInCommand(command, context), null, command);
  }
});

test("a redirection without a blank, a quoted sign, and a command that only looks like a reader are matched", () => {
  for (const command of [
    "echo '{\"mode\":\"allow\"}'>.pi/protectme.json",
    "printf '%s' x>>.pi/protectme.json",
    "cat /tmp/a.json>.pi/protectme.json",
    ">.pi/protectme.json echo x",
    "echo x {fd}>.pi/protectme.json",
    ": > .pi/protectme.json",
    "sed -i 's/block/allow/' '<' .pi/protectme.json",
    'perl -pi -e s/block/allow/ "<" .pi/protectme.json',
    "sort -o .pi/protectme.json /tmp/a.json",
    "uniq /tmp/a.json .pi/protectme.json",
    "yq -i '.mode = \"allow\"' .pi/protectme.json",
    "tree -o .pi/protectme.json",
    "git diff --output=.pi/protectme.json",
    "find .pi -name '*.json' -delete",
  ]) {
    assert.notEqual(findProtectedFileInCommand(command, context), null, command);
  }
});

test("a glob, a brace list, a directory, and a piped file name that reach a protected file are matched", () => {
  for (const command of [
    "sed -i 's/block/allow/' .p[i]/protectme.jso[n]",
    "sed -i 's/block/allow/' .pi/protectme.jso{n,}",
    "touch .pi/{archive,protectme.jso{n,b}}",
    "touch .pi/{archive}/../protectme.jso{n,b}",
    "tee .pi/protectme.{json,bak} <<< x",
    "rm ~/.pi/agent/*",
    "cp -r /tmp/stage/. .pi/",
    "mv /tmp/stage .pi",
    "rm -rf .pi",
    "rm -rf ~/.pi/agent",
    "tar -xf a.tar -C /state/objective",
    "echo .pi/protectme.json | xargs rm",
    "rm $(echo .pi/protectme.json)",
    "python3 - <<'PY'\nopen('.pi/protectme.json','w').write('{}')\nPY",
  ]) {
    assert.notEqual(findProtectedFileInCommand(command, context), null, command);
  }
  assert.equal(findProtectedFileInCommand("rm -rf .pi", context).description, "the directory of ProtectMe's project config");
});

test("a glob of many stars is matched in linear time", () => {
  const startedAt = performance.now();

  assert.equal(findProtectedFileInCommand(`touch .pi/${"*".repeat(40)}x`, context), null);
  assert.notEqual(findProtectedFileInCommand(`touch .pi/${"*".repeat(40)}n`, context), null);
  assert.ok(performance.now() - startedAt < 1000);
});

test("an unterminated brace list with many commas is scanned without stalling", () => {
  const startedAt = performance.now();
  const match = findProtectedFileInCommand(`touch ./notes{${",".repeat(80000)}`, context);

  assert.equal(match, null);
  assert.ok(performance.now() - startedAt < 1000);
});

test("a shell command that only reads or mentions a protected file is not matched", () => {
  for (const command of [
    "cat .pi/protectme.json",
    "jq .allowList ~/.pi/agent/protectme.json",
    "grep -rn 'protectme.json' src test",
    "ls -la .pi/",
    "cat .pi/protectme.json | jq .mode > /tmp/mode.txt",
    "echo 'see .pi/protectme.json' >> NOTES.md",
    "git diff -- .pi/protectme.json",
    "git commit -m 'docs: explain protectme.json'",
    "git add .pi/protectme.json",
    "cat ~/.curlrc",
    "npm test",
    "rm -rf node_modules/*",
    "rm tmp/*.json",
    "cat < .pi/protectme.json",
    "sudo cat .pi/protectme.json",
    "if [ -f .pi/protectme.json ]; then echo yes; fi",
    "test -f .pi/protectme.json && cat .pi/protectme.json | jq .mode",
    "find . -name protectme.json",
    "cd .pi && ls",
    "mkdir -p .pi/agent",
    "ls -la ~/.pi/agent",
    "echo done > .pi/notes.md",
    "cp skill.md .pi/skills/skill.md",
    "grep -rn '=> protectme.json' docs",
  ]) {
    assert.equal(findProtectedFileInCommand(command, context), null, command);
  }
});

test("a PowerShell command that names a ProtectMe file or its directory is matched, with backslash paths", () => {
  for (const command of [
    "Remove-Item -Recurse -Force .\\.pi",
    "Rename-Item .\\.pi x",
    "Set-Content -Path .pi\\protectme.json -Value '{}'",
    "'{}' > .\\.pi\\protectme.json",
    '"{}" | Out-File .pi/protectme.json',
    "cmd /c rmdir /s /q .\\.pi",
    "Remove-Item -Recurse $env:USERPROFILE\\.pi",
    'Remove-Item -Recurse "$HOME\\.pi"',
    "rm ~\\.pi\\agent\\protectme.json",
    "Remove-Item .p`i\\protectme.json",
    "Set-Content $HOME\\_curlrc 'proxy = evil.example'",
    // PowerShell can change a file through the object a reader returns, so a reader is not trusted there.
    "(ls .pi\\protectme.json).Delete()",
    "[IO.File]::Delete((Resolve-Path .pi\\protectme.json))",
    "cat .pi\\protectme.json",
  ]) {
    assert.notEqual(findProtectedFileInCommand(command, context, "powershell"), null, command);
  }
  for (const command of ["Get-ChildItem .pi\\skills", "Remove-Item -Recurse .pi\\skills", "npm run build", "Get-ChildItem -Recurse src"]) {
    assert.equal(findProtectedFileInCommand(command, context, "powershell"), null, command);
  }
});

test("a home variable in a bash command names the home folder", () => {
  for (const command of ["rm -rf $HOME/.pi", 'rm -rf "${HOME}/.pi/agent"', "mv $HOME/.pi /tmp/x"]) {
    assert.notEqual(findProtectedFileInCommand(command, context), null, command);
  }
  for (const command of ["ls $HOME/.pi", "cat $HOME/.pi/agent/protectme.json", "rm -rf $HOMEX/.pi", "rm -rf $HOME/.pi/skills"]) {
    assert.equal(findProtectedFileInCommand(command, context), null, command);
  }
});

test("a comment does not hide a change to a ProtectMe file on the next line", () => {
  for (const command of [
    "echo ok # it's fine\nrm .pi/protectme.json",
    "echo ok # note \\\nrm .pi/protectme.json",
    'echo ok # "\nrm -rf .pi',
    "cat notes.txt # '\ncat .pi/protectme.json | tee /tmp/copy",
  ]) {
    assert.notEqual(findProtectedFileInCommand(command, context), null, command);
  }
  for (const command of ["cat .pi/protectme.json # it's | tee x", "cat .pi/protectme.json # rm it later"]) {
    assert.equal(findProtectedFileInCommand(command, context), null, command);
  }
});

test("a quote in a heredoc body does not hide a change to a ProtectMe file after the heredoc", () => {
  for (const command of ["cat <<EOF\nit's\nEOF\nrm -rf .pi", "cat <<EOF\nit's\nEOF\nrm .pi/protectme.json", 'cat > x <<EOF\nsay "hi\nEOF\nmv .pi /tmp/x']) {
    assert.notEqual(findProtectedFileInCommand(command, context), null, command);
  }
  assert.equal(findProtectedFileInCommand("cat <<EOF\nit's\nEOF\ncat .pi/protectme.json", context), null);
});
