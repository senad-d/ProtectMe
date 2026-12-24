import { basename, dirname, resolve } from "node:path";

import { hasUnquotedPipeOrSubstitution, parseBashSegmentWords, splitBashCommandSegments, type BashRedirection } from "./bash-url-extractor.ts";

// A file that decides what ProtectMe allows. Only the user changes it.
export interface ProtectedFile {
  path: string;
  description: string;
}

export interface ProtectedFileContext {
  cwd: string;
  homeDir: string;
  files: ProtectedFile[];
  // Follows symbolic links, so a link to a protected file is the protected file. Defaults to the path as written.
  resolveLink?(path: string): string;
}

export interface ProtectedFileMatch {
  // The path or command word that names the file.
  reference: string;
  description: string;
}

// The names a command word must hold to point at a protected file or directory. Built once for a command.
interface ProtectedNames {
  // The file names, in lower case.
  fileNames: string[];
  // The last name of every protected file and directory, in lower case.
  lastNames: Set<string>;
}

const STARTUP_FILE_DESCRIPTION = "a startup file that sets where curl and wget connect and which credentials they send";
// curl reads ".curlrc" and ".config/curlrc", wget reads ".wgetrc", and both send the logins of ".netrc". The "_"
// names are the Windows spellings.
const STARTUP_FILE_NAMES = [".curlrc", "_curlrc", ".wgetrc", ".netrc", "_netrc", ".config/curlrc"];
const PATH_FIELD_PATTERN = /^(?:file_?path|path|file|file_?name|target|destination|dest|output|new_?path|old_?path)$/iu;
const VARIABLE_ASSIGNMENT_PATTERN = /^[A-Za-z_]\w*=/u;
// Words in front of the command that runs: shell keywords and wrappers that take the command as their next word.
const COMMAND_PREFIX_WORDS = new Set(["{", "if", "then", "elif", "else", "do", "while", "until", "!", "sudo", "command", "nice", "time", "nohup", "doas"]);
// Commands that print, compare, or move around and change no file content. A redirection of theirs is checked apart.
const READ_ONLY_COMMANDS = new Set([
  "[", "[[", "bat", "basename", "cat", "cd", "cmp", "column", "cut", "diff", "dirname", "du", "echo", "egrep", "fgrep", "file", "grep", "head",
  "jq", "less", "ls", "md5sum", "mkdir", "more", "nl", "popd", "printf", "pushd", "pwd", "readlink", "realpath", "rg", "sha1sum", "sha256sum",
  "shasum", "stat", "tail", "test", "type", "wc", "which",
]);
const READ_ONLY_GIT_SUBCOMMANDS = new Set(["add", "blame", "branch", "commit", "diff", "grep", "log", "ls-files", "rev-parse", "show", "status", "tag"]);
// The find actions that run a program, delete, or write a file.
const FIND_CHANGING_ACTIONS = /^-(?:delete|exec|execdir|ok|okdir|fprint0?|fprintf|fls)$/u;
const MAX_BRACE_EXPANSIONS = 64;
const POWERSHELL_HOME_PATTERN = /\$(?:env:)?(?:USERPROFILE|HOME)(?!\w)/giu;
// "$HOME" and "${HOME}" at the start of a path, as bash and PowerShell write the home folder.
const HOME_VARIABLE_PATTERN = /^(?:~|\$HOME|\$\{HOME\})(?=[\\/]|$)/u;
const PI_DIRECTORY_NAME = ".pi";

// The file a tool is about to change, when a path field of its input names a protected one.
export function findProtectedFileInToolInput(input: unknown, context: ProtectedFileContext): ProtectedFileMatch | null {
  if (typeof input !== "object" || input === null) return null;

  for (const [key, value] of Object.entries(input)) {
    if (typeof value !== "string" || !PATH_FIELD_PATTERN.test(key)) continue;

    const match = matchProtectedPath(value, context);
    if (match) return match;
  }

  return null;
}

// The protected file a shell command names outside a plain read: as a redirection target, as a word of a command
// that can change files, or inside an inline script. Only the command text is read.
export function findProtectedFileInCommand(command: string, context: ProtectedFileContext, shell: "bash" | "powershell" = "bash"): ProtectedFileMatch | null {
  const text = shell === "powershell" ? toBashPathSpelling(command) : command;
  const segments = splitBashCommandSegments(text).map(parseBashSegmentWords);
  // A command that only reads can still hand a file name to one that changes files ("echo path | xargs rm"), so
  // on a line with a pipe or substitution a reader is trusted only when every command on the line is one.
  // PowerShell can change a file through the object a reader returns, as in "(ls file).Delete()": no reader is trusted there.
  const readersAreTrusted = shell === "bash" && (!hasUnquotedPipeOrSubstitution(text) || segments.every(({ words }) => isReadOnlyCommand(words)));
  const names = buildProtectedNames(context);

  for (const { words, redirections } of segments) {
    const redirected = findProtectedOutput(redirections, context, names);
    if (redirected) return redirected;
    if (readersAreTrusted && isReadOnlyCommand(words)) continue;

    for (const word of words.slice(Math.max(0, findCommandIndex(words)))) {
      const match = matchProtectedReference(word, context, names);
      if (match) return match;
    }
  }

  return null;
}

function findProtectedOutput(
  redirections: BashRedirection[],
  context: ProtectedFileContext,
  names: ProtectedNames,
): ProtectedFileMatch | null {
  for (const { operator, target } of redirections) {
    if (!operator.includes(">")) continue;

    const match = matchProtectedReference(target, context, names);
    if (match) return match;
  }

  return null;
}

// PowerShell separates folders with a backslash, escapes with a backtick, and names the home folder by a variable.
function toBashPathSpelling(command: string): string {
  return command.replaceAll("`", "").replace(POWERSHELL_HOME_PATTERN, "~").replaceAll("\\", "/");
}

function findCommandIndex(words: string[]): number {
  return words.findIndex((word) => !VARIABLE_ASSIGNMENT_PATTERN.test(word) && !COMMAND_PREFIX_WORDS.has(word));
}

function isReadOnlyCommand(words: string[]): boolean {
  const commandIndex = findCommandIndex(words);
  if (commandIndex === -1) return true;

  const commandName = basename(words[commandIndex] ?? "").toLowerCase();
  const commandArguments = words.slice(commandIndex + 1);
  // "git diff --output=file" writes a file.
  if (commandName === "git") return READ_ONLY_GIT_SUBCOMMANDS.has(commandArguments[0] ?? "") && !commandArguments.some((word) => word.startsWith("--output"));
  if (commandName === "find") return !commandArguments.some((word) => FIND_CHANGING_ACTIONS.test(word));

  return READ_ONLY_COMMANDS.has(commandName);
}

// A command word names a protected file when it holds the file's name, as a path, as the end of one, or inside a
// longer text such as an inline script; when a glob or brace list in it expands to the file; or when it is a
// directory the file lives in, which a copy or a removal changes as a whole. No file is touched for this: a
// command can have a hundred thousand words.
function matchProtectedReference(word: string, context: ProtectedFileContext, names: ProtectedNames): ProtectedFileMatch | null {
  if (word.length === 0) return null;

  const value = word.includes("=") ? word.slice(word.lastIndexOf("=") + 1) : word;
  const lowerWord = word.toLowerCase();
  const startupFile = STARTUP_FILE_NAMES.some((name) => lowerWord.includes(name)) ? { reference: word, description: STARTUP_FILE_DESCRIPTION } : null;
  // Most words of a long command point at nothing protected. A look at the word settles that before a path is built.
  if (!mayNameProtectedPath(value, lowerWord, names)) return startupFile;

  const writtenPaths = /[*?[{]/u.test(value) ? expandBraceLists(value).map((path) => resolveWrittenPath(path, context)) : [resolveWrittenPath(value, context)];
  const named = context.files.filter(
    (file) =>
      lowerWord.includes(basename(file.path).toLowerCase()) ||
      writtenPaths.some((writtenPath) => isSamePath(writtenPath, file.path) || matchesPathGlob(writtenPath, file.path)),
  );
  if (named.length > 0) {
    // Two protected files can share a name. The one the word points at is the one to report.
    const file = named.find((candidate) => writtenPaths.some((writtenPath) => isSamePath(candidate.path, writtenPath))) ?? named[0]!;

    return { reference: word, description: file.description };
  }

  const directoryOwner = context.files.find((file) => listProtectedDirectories(file.path).some((directory) => writtenPaths.some((path) => isSamePath(path, directory))));
  if (directoryOwner) return { reference: word, description: `the directory of ${directoryOwner.description}` };

  return startupFile;
}

function buildProtectedNames(context: ProtectedFileContext): ProtectedNames {
  const fileNames = context.files.map((file) => basename(file.path).toLowerCase());
  const directoryNames = context.files.flatMap((file) => listProtectedDirectories(file.path)).map((directory) => basename(directory).toLowerCase());

  return { fileNames, lastNames: new Set([...fileNames, ...directoryNames]) };
}

// A word can point at a protected path only when it holds a protected file name, holds a pattern, or ends in the
// name of a protected file or directory. ".", "..", "~" and a variable stand for a folder the word does not name.
function mayNameProtectedPath(value: string, lowerWord: string, names: ProtectedNames): boolean {
  if (/[*?[{]/u.test(value) || names.fileNames.some((name) => lowerWord.includes(name))) return true;

  let end = value.length;
  while (end > 0 && (value[end - 1] === "/" || value[end - 1] === "\\")) end -= 1;
  const lastName = value.slice(Math.max(value.lastIndexOf("/", end - 1), value.lastIndexOf("\\", end - 1)) + 1, end);

  return lastName === "" || lastName === "." || lastName === ".." || /^[~$]/u.test(lastName) || names.lastNames.has(lastName.toLowerCase());
}

function matchProtectedPath(writtenPath: string, context: ProtectedFileContext): ProtectedFileMatch | null {
  if (writtenPath.length === 0) return null;

  const absolutePath = resolveWrittenPath(writtenPath, context);
  const resolveLink = context.resolveLink ?? ((path: string) => path);
  const spellings = [absolutePath, resolveLink(absolutePath)];

  for (const file of context.files) {
    const protectedSpellings = [file.path, resolveLink(file.path)];
    if (spellings.some((spelling) => protectedSpellings.some((protectedSpelling) => isSamePath(spelling, protectedSpelling)))) {
      return { reference: writtenPath, description: file.description };
    }
  }

  // Windows separates folders with a backslash.
  const lowerPath = absolutePath.toLowerCase().replaceAll("\\", "/");

  return STARTUP_FILE_NAMES.some((name) => lowerPath.endsWith(`/${name}`)) ? { reference: writtenPath, description: STARTUP_FILE_DESCRIPTION } : null;
}

// The directory of a protected file, and its parents up to the ".pi" directory: replacing or removing one of
// them replaces or removes the file without naming it.
function listProtectedDirectories(filePath: string): string[] {
  const directories = [dirname(filePath)];
  if (!filePath.split(/[\\/]/u).includes(PI_DIRECTORY_NAME)) return directories;

  while (basename(directories.at(-1) ?? "") !== PI_DIRECTORY_NAME) {
    const parent = dirname(directories.at(-1) ?? "");
    if (parent === directories.at(-1)) break;
    directories.push(parent);
  }

  return directories;
}

// "a.{json,bak}" is the two words "a.json" and "a.bak" to bash. Ranges such as "{1..3}" stay as written.
function expandBraceLists(word: string): string[] {
  let expansions = [word];

  for (let round = 0; round < MAX_BRACE_EXPANSIONS; round += 1) {
    const next = expansions.flatMap((text) => {
      const group = findBraceList(text);
      if (!group) return [text];

      const before = text.slice(0, group.start);
      const after = text.slice(group.end + 1);

      return text.slice(group.start + 1, group.end).split(",").map((choice) => `${before}${choice}${after}`);
    });
    if (next.length === expansions.length || next.length > MAX_BRACE_EXPANSIONS) break;
    expansions = next;
  }

  return expansions;
}

// Find the first innermost brace pair with a comma. A single scan avoids retrying each comma on an unclosed list.
function findBraceList(text: string): { start: number; end: number } | null {
  let start = -1;
  let hasComma = false;

  for (let end = 0; end < text.length; end += 1) {
    const character = text[end];
    if (character === "{") {
      start = end;
      hasComma = false;
    } else if (character === ",") {
      hasComma = true;
    } else if (character === "}") {
      if (start !== -1 && hasComma) return { start, end };
      start = -1;
    }
  }

  return null;
}

// Compares a written path that may hold globs with a real path, directory by directory: ".p[i]/protect*" names
// ".pi/protectme.json". A "*" never crosses a "/".
function matchesPathGlob(globPath: string, filePath: string): boolean {
  const globParts = globPath.split("/");
  const fileParts = filePath.split("/");
  if (globParts.length !== fileParts.length || !/[*?[]/u.test(globPath)) return false;

  return globParts.every((part, index) => matchesGlob(part.toLowerCase(), (fileParts[index] ?? "").toLowerCase()));
}

// Glob matching in time linear in pattern times text. A pattern built into a regular expression takes
// exponential time on a run of stars.
function matchesGlob(pattern: string, text: string): boolean {
  let patternIndex = 0;
  let textIndex = 0;
  let starIndex = -1;
  let starTextIndex = 0;

  while (textIndex < text.length) {
    const consumed = pattern[patternIndex] === "*" ? 0 : matchGlobCharacter(pattern, patternIndex, text[textIndex] ?? "");
    if (pattern[patternIndex] === "*") {
      starIndex = patternIndex;
      starTextIndex = textIndex;
      patternIndex += 1;
    } else if (consumed > 0) {
      patternIndex += consumed;
      textIndex += 1;
    } else if (starIndex !== -1) {
      patternIndex = starIndex + 1;
      starTextIndex += 1;
      textIndex = starTextIndex;
    } else {
      return false;
    }
  }
  while (pattern[patternIndex] === "*") patternIndex += 1;

  return patternIndex === pattern.length;
}

// How many pattern characters match this one text character: 1 for a literal or "?", the length of a "[...]"
// class, 0 for no match.
function matchGlobCharacter(pattern: string, patternIndex: number, character: string): number {
  const patternCharacter = pattern[patternIndex];
  if (patternCharacter === undefined) return 0;
  if (patternCharacter === "?") return 1;
  if (patternCharacter !== "[") return patternCharacter === character ? 1 : 0;

  const classEnd = pattern.indexOf("]", patternIndex + 2);
  if (classEnd === -1) return character === "[" ? 1 : 0;

  const members = pattern.slice(patternIndex + 1, classEnd);
  const negated = members.startsWith("!") || members.startsWith("^");
  const contains = isInGlobClass(negated ? members.slice(1) : members, character);

  return contains === negated ? 0 : classEnd - patternIndex + 1;
}

function isInGlobClass(members: string, character: string): boolean {
  for (let index = 0; index < members.length; index += 1) {
    const rangeEnd = members[index + 1] === "-" ? members[index + 2] : undefined;
    if (rangeEnd !== undefined) {
      if (character >= (members[index] ?? "") && character <= rangeEnd) return true;
      index += 2;
    } else if (members[index] === character) {
      return true;
    }
  }

  return false;
}

function resolveWrittenPath(writtenPath: string, context: ProtectedFileContext): string {
  const home = HOME_VARIABLE_PATTERN.exec(writtenPath)?.[0];
  if (home !== undefined) return resolve(context.homeDir, `.${writtenPath.slice(home.length)}`);

  return resolve(context.cwd, writtenPath);
}

// macOS and Windows file systems ignore case by default, so "ProtectMe.json" is the same file there.
function isSamePath(left: string, right: string): boolean {
  return left.toLowerCase() === right.toLowerCase();
}
