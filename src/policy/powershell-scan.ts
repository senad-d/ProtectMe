import { collectBashNetworkRequestCandidates, type BashNetworkRequestCandidate } from "./bash-url-extractor.ts";
import { collectGenericDestinations, extractStaticHostPrefix, UNSUPPORTED_NETWORK_OPTION_HOST } from "./generic-destination-scan.ts";
import { normalizeHostInput } from "./host-normalization.ts";

// One piece of a PowerShell command. A string and a "(...)" or "{...}" group stay whole, so a value made of
// several words is one value. "end" marks ";", "|", "&" and a line break.
interface PowerShellToken {
  kind: "word" | "quoted" | "group" | "end" | "redirect";
  text: string;
  // The value is computed when the command runs: it holds a variable, a subexpression, or a splat.
  dynamic: boolean;
  // The code of each "$(...)" inside the token.
  nested: string[];
  // A "{...}" group: a script block, which runs as written.
  block?: boolean;
  // An "@{...}" group: its statements are "key = value" entries.
  hashtable?: boolean;
}

// What kind of text a piece of code came from.
interface CodeMode {
  // A double-quoted string with a variable in it: the variable is filled in before the code runs.
  expanded?: boolean;
  hashtable?: boolean;
}

interface Statement {
  tokens: PowerShellToken[];
  // The statement follows the call operator "&" or the dot-source operator ".".
  called: boolean;
}

interface Command {
  kind: "expression" | "computed" | "web" | "runner" | "alias" | "cmdlet" | "native";
  name: string;
  argumentIndex: number;
  // "curl" and "wget" written without a path or an extension.
  bare: boolean;
}

interface Scan {
  command: string;
  found: Map<string, BashNetworkRequestCandidate>;
}

// A program statement written as a bash command, with what the bash rules found in it when that was already read.
interface Program {
  text: string;
  candidates?: BashNetworkRequestCandidate[];
}

type ParameterKind = "destination" | "value" | "switch";

// Cmdlets that connect to the host they are given.
const WEB_CMDLETS = new Set([
  "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "start-bitstransfer", "test-netconnection", "tnc", "test-connection", "resolve-dnsname",
  "send-mailmessage", "enter-pssession", "etsn", "new-pssession", "nsn", "test-wsman",
]);
// Commands that run their arguments as a command: a string, a program with its argument list, or the rest of the line.
const RUNNERS = new Set([
  "powershell", "pwsh", "cmd", "wsl", "iex", "invoke-expression", "icm", "invoke-command", "start-process", "saps", "start", "start-job", "sajb",
  "start-threadjob", "invoke-wmimethod", "invoke-cimmethod", "new-scheduledtaskaction", "register-scheduledjob",
]);
// Runners that are programs: every word after their own options belongs to the command they run.
const PROGRAM_RUNNERS = new Set(["powershell", "pwsh", "cmd", "wsl"]);
// Runners whose string is a command line of another shell.
const COMMAND_LINE_RUNNERS = new Set(["cmd", "wsl"]);
const ENCODED_COMMAND_RUNNERS = new Set(["powershell", "pwsh"]);
const ALIAS_CMDLETS = new Set(["set-alias", "new-alias", "sal", "nal"]);
// Programs that run what a pipe sends them.
const PIPE_SHELLS = new Set(["bash", "sh", "zsh"]);
// Cmdlets that only print or search their arguments. A URL in them is text while nothing else can read it.
const TEXT_CMDLETS = new Set([
  "write-host", "write-output", "write-verbose", "write-warning", "write-error", "write-debug", "write-information", "write", "select-string", "sls",
]);
// Programs that connect, looked for among the arguments of a runner.
const NETWORK_PROGRAMS = new Set(["curl", "wget", "ssh", "scp", "sftp", "nc", "ncat", "ftp", "tftp", "telnet", "nslookup", "bitsadmin", "certutil"]);
const ALIAS_PROGRAMS = new Set(["curl", "wget"]);
// Programs whose Windows version reads its options differently from the one the bash rules know.
const WINDOWS_PROGRAM_RULES: ReadonlyMap<string, string> = new Map([["ping", "ping:windows"]]);
const KEYWORDS = new Set([
  "if", "elseif", "else", "foreach", "for", "while", "do", "until", "switch", "try", "catch", "finally", "function", "filter", "param", "begin",
  "process", "end", "class", "enum", "using", "trap", "data", "break", "continue", "exit", "in", "workflow", "configuration", "dynamicparam", "clean",
]);
// Words in front of a command that do not change which command runs.
const PREFIX_WORDS = new Set([".", "return", "throw"]);
// Built-in aliases of cmdlets that treat their arguments as text or as paths.
const CMDLET_ALIASES = new Set([
  "%", "?", "sls", "gc", "gci", "gcm", "gal", "gi", "gp", "gm", "gps", "gsv", "gv", "select", "where", "sort", "group", "measure", "ft", "fl", "fw",
  "write", "ni", "ri", "mi", "ci", "cpi", "rni", "sl", "gl", "cls", "oh", "ogv", "ipmo", "rvpa", "sp", "sv", "rv", "clc", "ac", "compare", "dir",
  "del", "copy", "move", "ren", "md", "rd", "erase", "chdir", "popd", "pushd",
]);
// A cmdlet is named "Verb-Noun". These are the verbs PowerShell approves and the ones its own cmdlets add.
const CMDLET_VERBS = new Set([
  "add", "approve", "assert", "backup", "block", "build", "checkpoint", "clear", "close", "compare", "complete", "compress", "confirm", "connect",
  "convert", "convertfrom", "convertto", "copy", "debug", "deny", "deploy", "disable", "disconnect", "dismount", "edit", "enable", "enter", "exit",
  "expand", "export", "find", "foreach", "format", "get", "grant", "group", "hide", "import", "initialize", "install", "invoke", "join", "limit",
  "lock", "measure", "merge", "mount", "move", "new", "open", "optimize", "out", "ping", "pop", "protect", "publish", "push", "read", "receive",
  "redo", "register", "remove", "rename", "repair", "request", "reset", "resize", "resolve", "restart", "restore", "resume", "revoke", "save",
  "search", "select", "send", "set", "show", "skip", "sort", "split", "start", "step", "stop", "submit", "suspend", "switch", "sync", "tee", "test",
  "trace", "unblock", "undo", "uninstall", "unlock", "unprotect", "unpublish", "unregister", "update", "use", "wait", "watch", "where", "write",
]);
// Parameters of a web cmdlet whose value is a host or URL. PowerShell accepts any unique beginning of a name, such as "-Ur".
const WEB_DESTINATION_PARAMETERS = [
  "uri", "proxy", "computername", "cn", "source", "targetname", "hostname", "server", "smtpserver", "remoteaddress", "connectionuri",
];
// The same for every other cmdlet: "Get-Service -ComputerName db01" reads from that host.
const CMDLET_DESTINATION_PARAMETERS = ["computername", "cn", "uri", "proxy", "connectionuri", "smtpserver", "hostname"];
// Parameters of a web cmdlet whose value is not a host. One left out is the safe direction: its value is checked as a host.
const VALUE_PARAMETERS = [
  "method", "body", "headers", "contenttype", "useragent", "credential", "timeoutsec", "maximumredirection", "sessionvariable", "websession",
  "certificate", "certificatethumbprint", "form", "authentication", "token", "sslprotocol", "httpversion", "transferencoding", "retryintervalsec",
  "maximumretrycount", "custommethod", "proxycredential", "outfile", "infile", "port", "count", "destination", "displayname", "description",
  "priority", "type", "connectiontimeoutseconds", "operationtimeoutseconds", "maximumfollowrellink", "responseheadersvariable", "statuscodevariable",
  "unixsocket", "commontcpport", "hops", "informationlevel", "delay", "buffersize", "maxhops", "timetolive", "timeoutseconds", "tcpport", "to",
  "from", "subject", "cc", "bcc", "attachments", "encoding", "deliverynotificationoption", "transfertype", "transferpolicy", "retryinterval",
  "retrytimeout", "proxyusage", "proxylist", "proxybypass", "proxyauthentication", "securityflags", "erroraction", "warningaction",
  "informationaction", "errorvariable", "warningvariable", "informationvariable", "outvariable", "outbuffer", "pipelinevariable", "ea", "wa", "ev",
  "wv", "ov", "ob", "pv",
];
// Every parameter of Invoke-WebRequest in Windows PowerShell, where "curl" and "wget" are its aliases.
const ALIAS_PARAMETERS: ReadonlyMap<string, ParameterKind> = new Map<string, ParameterKind>([
  ...["uri", "proxy"].map((name): [string, ParameterKind] => [name, "destination"]),
  ...[
    "websession", "sessionvariable", "credential", "certificatethumbprint", "certificate", "useragent", "timeoutsec", "headers",
    "maximumredirection", "method", "proxycredential", "body", "contenttype", "transferencoding", "infile", "outfile", "erroraction",
    "warningaction", "informationaction", "errorvariable", "warningvariable", "informationvariable", "outvariable", "outbuffer", "pipelinevariable",
  ].map((name): [string, ParameterKind] => [name, "value"]),
  ...["usebasicparsing", "usedefaultcredentials", "disablekeepalive", "passthru", "proxyusedefaultcredentials", "verbose", "debug"].map(
    (name): [string, ParameterKind] => [name, "switch"],
  ),
]);
const ALIAS_PARAMETER_SHORT_NAMES: ReadonlyMap<string, ParameterKind> = new Map<string, ParameterKind>([
  ...["sv", "ea", "wa", "infa", "ev", "wv", "iv", "ov", "ob", "pv"].map((name): [string, ParameterKind] => [name, "value"]),
  ...["vb", "db"].map((name): [string, ParameterKind] => [name, "switch"]),
]);
const MIN_PARAMETER_PREFIX_LENGTH = 3;
// PowerShell reads an en dash, an em dash and a horizontal bar in front of a parameter as "-".
const PARAMETER_PATTERN = /^[-\u2013-\u2015]([A-Za-z][\w-]*)(?::(.*))?$/su;
// "/c" and "/v:on" of cmd, and every dash option.
const OPTION_WORD_PATTERN = /^[-\u2013-\u2015]|^\/[A-Za-z?](?::\S*)?$/u;
const ENCODED_COMMAND_OPTION = "encodedcommand";
const ASSIGNMENT_OPERATOR_PATTERN = /^(?:[-+*/%]|\?\?)?=$/u;
// What an assignment writes to: a variable, or one with a type in front.
const ASSIGNMENT_TARGET_PATTERN = /^[$[]/u;
// Calls that turn a string into code.
const SCRIPT_BLOCK_FACTORY_PATTERN = /(?:scriptblock\]::create|\.newscriptblock|\.addscript)$/iu;
// An assignment has at most this many words in front of its "=", as in "$a, $b, $c = ...".
const MAX_ASSIGNMENT_TARGETS = 3;
// A statement that starts like this computes a value and runs no command by name.
const EXPRESSION_START_PATTERN = /^[$[@\d+!-]/u;
const DIRECTORY_PATTERN = /^.*[\\/]/su;
const EXECUTABLE_EXTENSION_PATTERN = /\.(?:exe|cmd|bat|com)$/u;
// A positional that is a path, such as the folder a transfer writes to.
const LOCAL_PATH_PATTERN = /^(?:\.{1,2}(?:[\\/]|$)|[\\/~]|[A-Za-z]:[\\/])/u;
// "\\server\share" opens a connection to that server. "\\.\", "\\?\" and "\\wsl$\" are local.
const UNC_PATH_PATTERN = /(?<![\w\\/:.])(?:\\\\|\/\/)([A-Za-z0-9][A-Za-z0-9._-]*)(?:@\w+)?[\\/]/gu;
const LOCAL_UNC_SERVERS = new Set(["wsl.localhost"]);
// "$env:HTTPS_PROXY = 'host:3128'" sends the requests that follow through that host.
const PROXY_VARIABLE_PATTERN = /^(?:\$?env:)?(?:https?|all|ftp)_proxy$/iu;
// Commands that set a variable given as "name value".
const VARIABLE_SETTERS = new Set(["setx", "set-item", "si", "new-item", "ni"]);
// .NET classes and COM objects that connect, written as code: a type in brackets, a "New-Object" call, or a
// download or upload call. The same word in a search pattern or a commit message is text.
const NETWORK_CLIENT_TYPES = "webclient|httpclient|tcpclient|udpclient";
const NON_NETWORK_NET_TYPES = String.raw`servicepointmanager|securityprotocoltype|ipaddress\]|webutility|networkcredential|httpstatuscode|mime`;
const NETWORK_API_PATTERNS = [
  new RegExp(String.raw`\[[\w.]*(?<![a-z])net\.(?!${NON_NETWORK_NET_TYPES})[\w.]+\]`, "iu"),
  new RegExp(String.raw`\[[\w.]*(?:${NETWORK_CLIENT_TYPES})\]`, "iu"),
  new RegExp(String.raw`new-object\s+(?:-typename\s+)?['"]?[\w.]*(?:(?<![a-z])net\.|${NETWORK_CLIENT_TYPES})`, "iu"),
  /new-object\s+-com(?:object)?\s+['"]?[\w.]*(?:xmlhttp|winhttp|internetexplorer)/iu,
  /\.(?:download|upload)(?:string|file|data)\w*\s*\(/iu,
];
// "[Net.Sockets.TcpClient]::new('db.example', 443)": the host of a .NET call is a quoted name.
const HOST_LITERAL_PATTERN = /^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+(?::\d+)?$/u;
// A quoted name that is a type or a file, not a host.
const TYPE_NAME_PATTERN = /^(?:system|microsoft)\./iu;
const FILE_EXTENSIONS = new Set([
  "txt", "log", "json", "xml", "yml", "yaml", "csv", "htm", "html", "md", "zip", "gz", "tgz", "tar", "7z", "exe", "msi", "dll", "ps1", "psm1",
  "bat", "cmd", "sh", "py", "js", "ts", "pdf", "png", "jpg", "jpeg", "ini", "cfg", "conf", "bak", "tmp", "dat", "bin", "iso", "nupkg", "pem", "crt",
  "cer", "key", "pfx",
]);
const VALUE_PLACEHOLDER = "$PSVALUE";
const UNREADABLE_HOST_KEY = "\0unreadable";
const VARIABLE_DESTINATION_UNSUPPORTED_REASON =
  "the destination comes from a PowerShell variable or expression, so ProtectMe cannot determine it. Write the host literally.";
const MISSING_DESTINATION_UNSUPPORTED_REASON =
  "the command can open a network connection and names no destination ProtectMe can read. Write the full URL, with its scheme, in the command.";
const COMPUTED_COMMAND_UNSUPPORTED_REASON =
  "the command that runs comes from a PowerShell variable or expression, so ProtectMe cannot tell which program runs. Write the command literally.";
const ENCODED_COMMAND_UNSUPPORTED_REASON = "the command is passed as an encoded string, which ProtectMe cannot read. Pass it as plain text.";
const ALIASED_COMMAND_UNSUPPORTED_REASON =
  "the command gives a network command another name, so ProtectMe cannot follow where it runs. Call the command by its own name.";
const AMBIGUOUS_ALIAS_UNSUPPORTED_REASON =
  "this name is Invoke-WebRequest in Windows PowerShell and a separate program in PowerShell 7, and the two read these arguments as different destinations. Use Invoke-WebRequest, or the program name with \".exe\".";
const NESTING_UNSUPPORTED_REASON = "the command is nested too deeply for ProtectMe to read. Run the request as a plain command.";
const REPORTED_TEXT_MAX_LENGTH = 80;
const REPORTED_TOKEN_COUNT = 12;
const MAX_NESTING_DEPTH = 12;
const MAX_ALIAS_ARGUMENTS = 2048;

/**
 * Finds the destinations of a PowerShell command. PowerShell is not parsed as a language: the command is cut into
 * statements, and each statement is read by what runs it.
 *
 * - A URL with a scheme, an IPv4 address and a proxy variable count in every statement that is not a program,
 *   and a "\\server\share" path counts anywhere.
 * - A web cmdlet must show a destination of its own, so a URL elsewhere in the command does not cover for it.
 * - A program is read by the bash rules, so "curl.exe", "ssh" and "git" behave as they do in the bash tool.
 * - A string or a block that another command runs is read as a command.
 *
 * A destination that comes from a variable, and a command that cannot be read, fail closed.
 */
export function extractPowerShellNetworkRequestCandidates(command: string): BashNetworkRequestCandidate[] {
  const scan: Scan = { command, found: new Map() };
  const tokens = tokenizePowerShell(command);

  for (const word of listWords(tokens, 0)) {
    for (const match of word.matchAll(UNC_PATH_PATTERN)) {
      const server = (match[1] ?? "").toLowerCase();
      if (!LOCAL_UNC_SERVERS.has(server)) addDestination(scan, match[0], normalizeHostInput(server).host, MISSING_DESTINATION_UNSUPPORTED_REASON);
    }
  }
  scanTokens(tokens, scan, 0);
  if (NETWORK_API_PATTERNS.some((pattern) => pattern.test(command))) {
    addQuotedHostLiterals(tokens, scan, 0);
    // A .NET call shows its host in no fixed place: without any destination in the command it cannot be checked.
    if (scan.found.size === 0) addUnreadable(scan, command, MISSING_DESTINATION_UNSUPPORTED_REASON);
  }

  return [...scan.found.values()];
}

function scanCode(code: string, scan: Scan, depth: number, mode: CodeMode = {}): void {
  if (depth <= MAX_NESTING_DEPTH) scanTokens(tokenizePowerShell(code), scan, depth, mode);
  else if (code.trim().length > 0) addUnreadable(scan, code, NESTING_UNSUPPORTED_REASON);
}

function scanTokens(tokens: PowerShellToken[], scan: Scan, depth: number, mode: CodeMode = {}): void {
  for (const pipeline of splitPipelines(tokens)) scanPipeline(pipeline, scan, depth, mode);
}

// Cuts the tokens into pipelines at ";" and line breaks, and each pipeline into statements at "|" and "&".
function splitPipelines(tokens: PowerShellToken[]): Statement[][] {
  const pipelines: Statement[][] = [];
  let pipeline: Statement[] = [];
  let statement: Statement = { tokens: [], called: false };
  const endStatement = (nextIsCalled: boolean): void => {
    if (statement.tokens.length > 0) pipeline.push(statement);
    statement = { tokens: [], called: nextIsCalled };
  };

  for (const token of [...tokens, { kind: "end", text: ";", dynamic: false, nested: [] } satisfies PowerShellToken]) {
    if (token.kind !== "end") {
      statement.tokens.push(token);
      continue;
    }

    endStatement(token.text === "&");
    if (token.text === "|" || token.text === "&") continue;

    if (pipeline.length > 0) pipelines.push(pipeline);
    pipeline = [];
  }

  return pipelines;
}

function scanPipeline(pipeline: Statement[], scan: Scan, depth: number, mode: CodeMode): void {
  const commands = pipeline.map((statement) => readCommand(statement, mode));
  // "'iwr host' | iex": a command that runs its input makes the text in front of it a command.
  const textRuns = commands.slice(1).some((command) => command.kind === "runner" || PIPE_SHELLS.has(command.name));
  // Programs that pipe into each other are read together, as one bash command line.
  let programs: Program[] = [];
  const readPrograms = (): void => {
    const [first] = programs;
    const text = programs.map((program) => program.text).join(" | ");
    // A program that stands alone and has no argument names no destination.
    const hasArguments = programs.length > 1 || text.includes(" ");
    const known = programs.length === 1 && !textRuns ? first?.candidates : undefined;
    if (hasArguments) addBashCandidates(known ?? collectBashNetworkRequestCandidates(text, !textRuns), scan);
    programs = [];
  };

  pipeline.forEach((statement, index) => {
    const command = commands[index];
    if (!command) return;

    const isPlainText = pipeline.length === 1 && TEXT_CMDLETS.has(command.name) && !statement.tokens.some((token) => token.kind === "redirect");
    const program = scanStatement(statement.tokens, command, { textRuns, isInnerStatement: false, isPlainText }, scan, depth);
    if (program === null) readPrograms();
    else programs.push(program);
  });
  readPrograms();
}

// Reads one statement. Returns the statement as a bash command when it runs a program, for the caller to read.
// isInnerStatement: the tokens are the arguments of a runner, whose own statement was already scanned.
function scanStatement(
  tokens: PowerShellToken[],
  command: Command,
  options: { textRuns: boolean; isInnerStatement: boolean; isPlainText: boolean },
  scan: Scan,
  depth: number,
): Program | null {
  if (!options.isInnerStatement) {
    tokens.forEach((token, index) => {
      const makesCode = index > 0 && SCRIPT_BLOCK_FACTORY_PATTERN.test(tokens[index - 1]?.text ?? "");
      if (token.kind === "group" && makesCode) scanScriptBlockSource(token.text, scan, depth);
      else if (token.kind === "group") scanCode(token.text, scan, depth + 1, { hashtable: token.hashtable === true });
      for (const code of token.nested) scanCode(code, scan, depth + 1);
      if (options.textRuns && token.kind === "quoted") scanCode(token.text, scan, depth + 1, { expanded: token.dynamic });
    });
    addProxyVariable(tokens, command, scan);
    if (command.kind !== "native" && !options.isPlainText) addGenericDestinations(tokens, scan);
  }

  const argumentTokens = dropRedirections(tokens.slice(command.argumentIndex));
  if (command.kind === "native") return readProgram(command, tokens.slice(command.argumentIndex), scan);
  if (command.kind === "computed") addUnreadable(scan, describeTokens(tokens), COMPUTED_COMMAND_UNSUPPORTED_REASON);
  else if (command.kind === "web") scanWebCommand(argumentTokens, scan);
  else if (command.kind === "runner") scanRunner(command.name, argumentTokens, scan, depth);
  else if (command.kind === "cmdlet") scanCmdletParameters(argumentTokens, scan);
  else if (command.kind === "alias" && argumentTokens.some((token) => NETWORK_PROGRAMS.has(readName(token)) || WEB_CMDLETS.has(readName(token)))) {
    addUnreadable(scan, describeTokens(tokens), ALIASED_COMMAND_UNSUPPORTED_REASON);
  }

  return null;
}

// URLs with a scheme, IPv4 addresses and proxy settings among the words and strings of a statement.
function addGenericDestinations(tokens: PowerShellToken[], scan: Scan): void {
  const words = tokens.flatMap((token) => (token.kind === "word" || token.kind === "quoted" ? splitWords(token.text) : []));

  for (const destination of collectGenericDestinations(words, null)) addDestination(scan, destination.rawTarget, destination.host);
}

// "$env:HTTPS_PROXY = 'host:3128'" and "setx HTTPS_PROXY host:3128" send the requests that follow through that host.
function addProxyVariable(tokens: PowerShellToken[], command: Command, scan: Scan): void {
  tokens.forEach((token, index) => {
    if ((token.kind !== "word" && token.kind !== "quoted") || !PROXY_VARIABLE_PATTERN.test(token.text)) return;

    const next = tokens[index + 1];
    const isAssignment = next?.kind === "word" && next.text === "=";
    if (!isAssignment && !VARIABLE_SETTERS.has(command.name)) return;

    const value = isAssignment ? tokens[index + 2] : next;
    const isValue = value?.kind === "quoted" || (value?.kind === "word" && !PARAMETER_PATTERN.test(value.text));
    // An empty value and "$null" clear the proxy.
    if (value && isValue && value.text.length > 0 && value.text.toLowerCase() !== "$null") addHostValue(value, true, scan);
  });
}

// "[scriptblock]::Create('...')" turns its string into code. Anything else in the call is computed.
function scanScriptBlockSource(code: string, scan: Scan, depth: number): void {
  for (const token of tokenizePowerShell(code)) {
    if (token.kind === "quoted") scanCode(token.text, scan, depth + 1, { expanded: token.dynamic });
    else if (token.kind !== "end") addUnreadable(scan, token.text, COMPUTED_COMMAND_UNSUPPORTED_REASON);
  }
}

// True when the code runs a command by name somewhere, at any depth. Code that only joins strings does not.
function containsCommand(code: string, depth: number): boolean {
  return splitPipelines(tokenizePowerShell(code))
    .flat()
    .some((statement) => {
      const { kind } = readCommand(statement, {});
      if (kind !== "expression" && kind !== "computed") return true;

      return depth < MAX_NESTING_DEPTH && statement.tokens.some((token) => readInnerCode(token).some((inner) => containsCommand(inner, depth + 1)));
    });
}

// Finds the command of a statement, past an assignment, the call operator, and "return".
function readCommand(statement: Statement, mode: CodeMode): Command {
  const { tokens } = statement;
  const expression: Command = { kind: "expression", name: "", argumentIndex: tokens.length, bare: false };
  // "key = value" in a hashtable runs no command. Its value is read as text and as code.
  if (mode.hashtable === true && isAssignmentSign(tokens[1])) return expression;

  const { index, called } = readCommandPrefix(statement);
  const token = tokens[index];
  if (!token || token.kind === "redirect" || token.kind === "end") return expression;
  // "& { ... }" runs the block, which is read as code. "& (...)" runs whatever the expression returns.
  if (token.kind === "group") return called && token.block !== true ? { ...expression, kind: "computed" } : expression;

  const baseName = token.text.replace(DIRECTORY_PATTERN, "");
  const isComputed = token.dynamic && baseName.includes("$");
  // In a string that is filled in before it runs, a variable in front is the command.
  if (isComputed && (called || (mode.expanded === true && token.kind === "word"))) return { ...expression, kind: "computed" };
  if (isComputed || (!called && isExpressionToken(token))) return expression;

  const name = baseName.toLowerCase().replace(EXECUTABLE_EXTENSION_PATTERN, "");

  return { kind: classifyCommand(name), name, argumentIndex: index + 1, bare: token.text.toLowerCase() === name };
}

function readCommandPrefix({ tokens, called: callOperator }: Statement): { index: number; called: boolean } {
  let index = assignmentValueIndex(tokens);
  let called = callOperator && index === 0;

  for (let token = tokens[index]; token?.kind === "word" && PREFIX_WORDS.has(token.text.toLowerCase()); token = tokens[index]) {
    called ||= token.text === ".";
    index += 1;
  }

  return { index, called };
}

function isAssignmentSign(token: PowerShellToken | undefined): boolean {
  return token?.kind === "word" && ASSIGNMENT_OPERATOR_PATTERN.test(token.text);
}

// "$x = command": every word before the sign is a variable. A lone "=" among command arguments is not an assignment.
function assignmentValueIndex(tokens: PowerShellToken[]): number {
  const signIndex = tokens.slice(1, MAX_ASSIGNMENT_TARGETS + 1).findIndex(isAssignmentSign) + 1;
  const assigns = signIndex > 0 && tokens.slice(0, signIndex).every((token) => token.kind === "word" && ASSIGNMENT_TARGET_PATTERN.test(token.text));

  return assigns ? signIndex + 1 : 0;
}

function isExpressionToken(token: PowerShellToken): boolean {
  return token.kind === "quoted" || EXPRESSION_START_PATTERN.test(token.text) || token.text.includes("=");
}

function classifyCommand(name: string): Command["kind"] {
  if (name.length === 0 || KEYWORDS.has(name)) return "expression";
  if (WEB_CMDLETS.has(name)) return "web";
  if (ALIAS_CMDLETS.has(name)) return "alias";
  if (RUNNERS.has(name)) return "runner";

  const dash = name.indexOf("-");
  const hasCmdletName = dash > 0 && CMDLET_VERBS.has(name.slice(0, dash)) && /^[a-z]/u.test(name[dash + 1] ?? "");

  return CMDLET_ALIASES.has(name) || hasCmdletName ? "cmdlet" : "native";
}

// Reads the parameters of a web cmdlet. The value of a destination parameter and every positional are
// destinations. The cmdlet must show one, or it fails closed.
function scanWebCommand(tokens: PowerShellToken[], scan: Scan): void {
  let hasDestination = false;
  let pending: ParameterKind | null = null;

  for (const token of tokens) {
    const parameter = readTokenParameter(token, WEB_DESTINATION_PARAMETERS);
    const inlineValue = parameter?.inlineValue;
    if (parameter && inlineValue === undefined) {
      pending = pendingParameterKind(parameter.kind);
      continue;
    }

    const kind = parameter?.kind ?? pending;
    pending = null;
    if (kind === "value" || kind === "switch") continue;

    const value = inlineValue === undefined ? token : buildWord(inlineValue, token.dynamic);
    if (addHostValue(value, kind === "destination", scan)) hasDestination = true;
  }
  if (!hasDestination) addUnreadable(scan, describeTokens(tokens), MISSING_DESTINATION_UNSUPPORTED_REASON);
}

// "-ComputerName host" and "-Uri url" on any cmdlet. Its other arguments are text.
function scanCmdletParameters(tokens: PowerShellToken[], scan: Scan): void {
  tokens.forEach((token, index) => {
    const parameter = readTokenParameter(token, CMDLET_DESTINATION_PARAMETERS);
    if (parameter?.kind !== "destination") return;

    const value = parameter.inlineValue === undefined ? tokens[index + 1] : buildWord(parameter.inlineValue, token.dynamic);
    // "-ComputerName ." is this machine.
    if (value && value.text !== ".") addHostValue(value, true, scan);
  });
}

// Reads what a runner runs: a command string is code, and a program followed by its arguments is a statement.
function scanRunner(name: string, tokens: PowerShellToken[], scan: Scan, depth: number): void {
  if (depth >= MAX_NESTING_DEPTH) {
    addUnreadable(scan, describeTokens(tokens), NESTING_UNSUPPORTED_REASON);
    return;
  }
  if (ENCODED_COMMAND_RUNNERS.has(name) && tokens.some(isEncodedCommandOption)) addUnreadable(scan, name, ENCODED_COMMAND_UNSUPPORTED_REASON);

  scanCmdletParameters(tokens, scan);
  scanRunnerStrings(name, tokens, scan, depth);

  // A dash word that is not quoted is a parameter of a runner cmdlet itself, and part of the command of a program.
  const ownParameter = (token: PowerShellToken): boolean => token.kind === "word" && !token.dynamic && PARAMETER_PATTERN.test(token.text);
  const argumentTokens = PROGRAM_RUNNERS.has(name) ? tokens : tokens.filter((token) => !ownParameter(token));
  const firstIndex = argumentTokens.findIndex((token) => !(token.kind === "word" && OPTION_WORD_PATTERN.test(token.text)));
  const first = argumentTokens[firstIndex];
  // "iex ('iw' + 'r host')": an expression that runs no command of its own builds the command from pieces.
  const isBuiltFromPieces = first?.kind === "group" && first.block !== true && !containsCommand(first.text, depth + 1);
  // A script block and a command string were read as code above.
  if (!first || (first.kind === "group" && !isBuiltFromPieces) || (first.kind !== "group" && /\s/u.test(first.text))) return;
  if (isBuiltFromPieces || (first.dynamic && first.nested.length === 0)) {
    addUnreadable(scan, `${name} ${first.text}`, COMPUTED_COMMAND_UNSUPPORTED_REASON);
    return;
  }

  scanRunnerProgram(argumentTokens.slice(firstIndex), scan, depth);
}

function scanRunnerStrings(name: string, tokens: PowerShellToken[], scan: Scan, depth: number): void {
  for (const token of tokens) {
    if (token.kind !== "quoted") continue;

    scanCode(token.text, scan, depth + 1, { expanded: token.dynamic });
    // The string of "cmd /c" is a command line of that shell, which the bash rules read closely enough.
    if (COMMAND_LINE_RUNNERS.has(name) && !token.dynamic) addBashCandidates(collectBashNetworkRequestCandidates(token.text, true), scan);
  }
}

function scanRunnerProgram(tokens: PowerShellToken[], scan: Scan, depth: number): void {
  const words = tokens.flatMap(splitArgumentWords);
  const commandIndex = words.findIndex((token) => {
    const wordName = readName(token);

    return WEB_CMDLETS.has(wordName) || RUNNERS.has(wordName) || NETWORK_PROGRAMS.has(wordName);
  });
  const statement: Statement = { tokens: words.slice(Math.max(commandIndex, 0)), called: true };
  const program = scanStatement(statement.tokens, readCommand(statement, {}), { textRuns: false, isInnerStatement: true, isPlainText: false }, scan, depth + 1);

  if (program !== null) addBashCandidates(program.candidates ?? collectBashNetworkRequestCandidates(program.text, true), scan);
}

// Writes a program statement again as a bash command, every argument quoted, so the bash rules can read it.
// Returns null when the statement cannot be read by them: "curl" and "wget" with two meanings.
function readProgram(command: Command, tokens: PowerShellToken[], scan: Scan): Program | null {
  const programName = WINDOWS_PROGRAM_RULES.get(command.name) ?? command.name;
  const text = [`'${programName.replaceAll("'", "")}'`, ...tokens.map(toBashWord)].join(" ");
  const aliasHosts = command.bare && ALIAS_PROGRAMS.has(command.name) ? readAliasHosts(dropRedirections(tokens)) : null;
  if (aliasHosts === null || aliasHosts.size === 0) return { text };

  // In Windows PowerShell the same line runs Invoke-WebRequest. Both readings must name the same hosts.
  const candidates = collectBashNetworkRequestCandidates(text, true);
  const programHosts = new Set(candidates.map((candidate) => (candidate.unsupportedReason ? UNREADABLE_HOST_KEY : candidate.host)));
  if (programHosts.has(UNREADABLE_HOST_KEY) || hasSameEntries(aliasHosts, programHosts)) return { text, candidates };

  addUnreadable(scan, describeTokens([buildWord(command.name, false), ...tokens]), AMBIGUOUS_ALIAS_UNSUPPORTED_REASON);
  return null;
}

// The hosts "curl" or "wget" reaches as the Invoke-WebRequest alias, or null when that cmdlet rejects the arguments.
function readAliasHosts(tokens: PowerShellToken[]): Set<string> | null {
  const hosts = new Set<string>();
  let pending: ParameterKind | null = null;
  // No real request has this many arguments. The line is then read as having two meanings.
  if (tokens.length > MAX_ALIAS_ARGUMENTS) return new Set([UNREADABLE_HOST_KEY]);

  for (const token of tokens) {
    if (pending !== null || !isDashOption(token)) {
      if (pending !== "value") hosts.add(readHostKey(token));
      pending = null;
      continue;
    }

    const parameter = readAliasOption(token.text);
    if (parameter === null) return null;

    const { kind, inlineValue } = parameter;
    if (inlineValue === undefined) pending = pendingParameterKind(kind);
    else if (kind === "destination") hosts.add(readHostKey(buildWord(inlineValue, token.dynamic)));
  }

  return hosts;
}

function readAliasOption(word: string): { kind: ParameterKind; inlineValue: string | undefined } | null {
  const match = PARAMETER_PATTERN.exec(word);
  if (!match) return null;

  const kind = resolveAliasParameter((match[1] ?? "").toLowerCase());

  return kind === null ? null : { kind, inlineValue: match[2] };
}

function isDashOption(token: PowerShellToken): boolean {
  return token.kind === "word" && /^[-\u2013-\u2015]/u.test(token.text);
}

// An exact name wins. Otherwise the written name must be the beginning of exactly one parameter.
function resolveAliasParameter(writtenName: string): ParameterKind | null {
  const exact = ALIAS_PARAMETERS.get(writtenName) ?? ALIAS_PARAMETER_SHORT_NAMES.get(writtenName);
  if (exact) return exact;

  const matches = [...ALIAS_PARAMETERS.keys()].filter((name) => name.startsWith(writtenName));

  return matches.length === 1 ? (ALIAS_PARAMETERS.get(matches[0] ?? "") ?? null) : null;
}

function readHostKey(token: PowerShellToken): string {
  if (token.kind === "group") return UNREADABLE_HOST_KEY;

  const target = token.dynamic ? extractStaticHostPrefix(token.text) : token.text;

  return (target === null ? null : normalizeHostInput(target).host) ?? UNREADABLE_HOST_KEY;
}

function hasSameEntries(left: Set<string>, right: Set<string>): boolean {
  return left.size === right.size && [...left].every((entry) => right.has(entry));
}

function pendingParameterKind(kind: ParameterKind): ParameterKind | null {
  return kind === "switch" ? null : kind;
}

function readTokenParameter(token: PowerShellToken, destinationParameters: readonly string[]): { kind: ParameterKind; inlineValue?: string } | null {
  if (token.kind !== "word") return null;

  const match = PARAMETER_PATTERN.exec(token.text);
  if (!match) return null;

  const name = (match[1] ?? "").toLowerCase();
  const base = match[2] === undefined ? {} : { inlineValue: match[2] };
  if (destinationParameters.some((parameter) => isParameterName(name, parameter))) return { kind: "destination", ...base };

  return { kind: VALUE_PARAMETERS.some((parameter) => isParameterName(name, parameter)) ? "value" : "switch", ...base };
}

// "-Uri", and the beginnings PowerShell accepts for it: "-Ur" and "-U".
function isParameterName(writtenName: string, parameterName: string): boolean {
  if (writtenName === parameterName) return true;

  return parameterName.startsWith(writtenName) && (writtenName.length >= MIN_PARAMETER_PREFIX_LENGTH || parameterName === "uri");
}

// "-EncodedCommand" and its beginnings "-e", "-en", "-enc", and the short name "-ec".
function isEncodedCommandOption(token: PowerShellToken): boolean {
  const name = token.kind === "word" ? (PARAMETER_PATTERN.exec(token.text)?.[1] ?? "").toLowerCase() : "";

  return name === "ec" || (name.length > 0 && ENCODED_COMMAND_OPTION.startsWith(name));
}

// Adds the host of a value and returns whether the value names a destination. named is false for a positional.
function addHostValue(token: PowerShellToken, named: boolean, scan: Scan): boolean {
  const target = readHostTarget(token);
  if (target === null) {
    addUnreadable(scan, token.text, VARIABLE_DESTINATION_UNSUPPORTED_REASON);
    return true;
  }
  if (!named && LOCAL_PATH_PATTERN.test(target)) return false;

  addDestination(scan, token.text, normalizeHostInput(target).host, MISSING_DESTINATION_UNSUPPORTED_REASON);
  return true;
}

function readHostTarget(token: PowerShellToken): string | null {
  if (token.kind === "group") return null;

  return token.dynamic ? extractStaticHostPrefix(token.text) : token.text;
}

function isQuotedHostLiteral(token: PowerShellToken): boolean {
  if (token.kind !== "quoted" || token.dynamic || !HOST_LITERAL_PATTERN.test(token.text) || TYPE_NAME_PATTERN.test(token.text)) return false;

  return !FILE_EXTENSIONS.has(token.text.slice(token.text.lastIndexOf(".") + 1).toLowerCase());
}

function addQuotedHostLiterals(tokens: PowerShellToken[], scan: Scan, depth: number): void {
  for (const token of tokens) {
    if (isQuotedHostLiteral(token)) addDestination(scan, token.text, normalizeHostInput(token.text).host, MISSING_DESTINATION_UNSUPPORTED_REASON);
    if (depth >= MAX_NESTING_DEPTH) continue;

    for (const code of readInnerCode(token)) addQuotedHostLiterals(tokenizePowerShell(code), scan, depth + 1);
  }
}

// A host keeps the "command" kind, so a request of the powershell tool is never judged read-only: those rules
// read bash, and in Windows PowerShell a pipe into the "curl" alias sends its input with the request.
function addBashCandidates(candidates: BashNetworkRequestCandidate[], scan: Scan): void {
  for (const candidate of candidates) {
    if (candidate.unsupportedReason) addUnreadable(scan, candidate.rawTarget, candidate.unsupportedReason, candidate.cli);
    else addDestination(scan, candidate.rawTarget, candidate.host);
  }
}

function addDestination(scan: Scan, rawTarget: string, host: string | null, unreadableReason = VARIABLE_DESTINATION_UNSUPPORTED_REASON): void {
  if (host === null) addUnreadable(scan, rawTarget, unreadableReason);
  else if (!scan.found.has(host)) scan.found.set(host, { cli: "command", rawTarget, host, segment: scan.command, segmentIndex: 0, tokenIndex: 0 });
}

function addUnreadable(scan: Scan, text: string, unsupportedReason: string, cli: BashNetworkRequestCandidate["cli"] = "command"): void {
  const rawTarget = truncateText(text);
  const key = `\0${unsupportedReason}\0${rawTarget}`;
  if (scan.found.has(key)) return;

  scan.found.set(key, { cli, rawTarget, host: UNSUPPORTED_NETWORK_OPTION_HOST, segment: scan.command, segmentIndex: 0, tokenIndex: 0, unsupportedReason });
}

// Every word of the command, groups and strings opened up, for the scan that looks for URLs and addresses.
function listWords(tokens: PowerShellToken[], depth: number): string[] {
  return tokens.flatMap((token) => {
    if (token.kind === "end" || token.kind === "redirect") return [];

    const innerWords = readInnerCode(token).flatMap((code) => (depth < MAX_NESTING_DEPTH ? listWords(tokenizePowerShell(code), depth + 1) : splitWords(code)));

    return token.kind === "group" ? innerWords : [...splitWords(token.text), ...innerWords];
  });
}

function readInnerCode(token: PowerShellToken): string[] {
  return token.kind === "group" ? [token.text] : token.nested;
}

function splitWords(text: string): string[] {
  return text.split(/\s+/u).filter((word) => word.length > 0);
}

// A quoted argument list such as '-s https://host' is several arguments of the program it is passed to.
function splitArgumentWords(token: PowerShellToken): PowerShellToken[] {
  if (token.kind !== "quoted") return [token];

  return splitWords(token.text).map((text) => buildWord(text, token.dynamic && text.includes("$")));
}

function buildWord(text: string, dynamic: boolean): PowerShellToken {
  return { kind: "word", text, dynamic, nested: [] };
}

// The name a word has as a command: no folder, no ".exe", lower case.
function readName(token: PowerShellToken): string {
  if (token.kind !== "word" && token.kind !== "quoted") return "";

  return token.text.replace(DIRECTORY_PATTERN, "").toLowerCase().replace(EXECUTABLE_EXTENSION_PATTERN, "");
}

// Takes out each redirection and the file it names. "2>&1" names no file.
function dropRedirections(tokens: PowerShellToken[]): PowerShellToken[] {
  const kept: PowerShellToken[] = [];

  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    if (!token) continue;
    if (token.kind !== "redirect") kept.push(token);
    else if (!/&\d$/u.test(token.text)) index += 1;
  }

  return kept;
}

// A literal argument is single-quoted for bash. A computed one keeps its "$", so the bash rules see an expansion.
function toBashWord(token: PowerShellToken): string {
  // "*>" is every stream of PowerShell.
  if (token.kind === "redirect") return token.text.replace("*", "");
  if (token.kind === "group") return `"${VALUE_PLACEHOLDER}"`;
  const escapedSingleQuote = String.raw`'\''`;
  const escapeMatchedCharacter = String.raw`\$&`;
  if (!token.dynamic) return `'${token.text.replaceAll("'", escapedSingleQuote)}'`;

  return `"${token.text.replace(/[\\"`]/gu, escapeMatchedCharacter)}"`;
}

function describeTokens(tokens: PowerShellToken[]): string {
  return tokens
    .slice(0, REPORTED_TOKEN_COUNT)
    .map((token) => token.text)
    .join(" ");
}

function truncateText(text: string): string {
  const singleLine = text.slice(0, REPORTED_TEXT_MAX_LENGTH * 4).replace(/\s+/gu, " ");

  return singleLine.length > REPORTED_TEXT_MAX_LENGTH ? `${singleLine.slice(0, REPORTED_TEXT_MAX_LENGTH)}…` : singleLine;
}

function tokenizePowerShell(command: string): PowerShellToken[] {
  const tokens: PowerShellToken[] = [];
  // The word is only appended to. What the loop needs to know about it is kept beside it, because reading a
  // long string that is still being built costs its whole length each time.
  let word = "";
  let firstCharacter = "";
  let lastCharacter = "";
  let hasAssignment = false;
  let dynamic = false;
  let nested: string[] = [];
  const push = (kind: PowerShellToken["kind"], text: string, extra: Partial<PowerShellToken> = {}): void => {
    tokens.push({ kind, text, dynamic: false, nested: [], ...extra });
  };
  const append = (text: string): void => {
    if (text.length === 0) return;
    if (word.length === 0) firstCharacter = text[0] ?? "";
    lastCharacter = text.at(-1) ?? "";
    word += text;
  };
  const endWord = (): void => {
    // "@params" passes the entries of $params as arguments.
    const splat = firstCharacter === "@" && /^@[A-Za-z_]/u.test(word);
    if (word.length > 0) push("word", splat ? `$${word.slice(1)}` : word, { dynamic: dynamic || splat, nested });
    word = "";
    firstCharacter = "";
    lastCharacter = "";
    hasAssignment = false;
    dynamic = false;
    nested = [];
  };

  const readHereString = (index: number, quote: string): number => {
    endWord();
    const closeIndex = command.indexOf(`\n${quote}@`, index + 2);
    const end = closeIndex === -1 ? command.length : closeIndex;
    const text = command.slice(index + 2, end);
    const expands = readQuoteKind(quote) === '"' && text.includes("$");
    push("quoted", text, { dynamic: expands, nested: expands ? collectSubexpressions(text) : [] });

    return closeIndex === -1 ? end : end + 3;
  };
  const readString = (index: number): number => {
    const quoted = readQuoted(command, index);
    // A string glued to a word, as in -Uri:"host", is part of that word.
    if (word.length === 0) push("quoted", quoted.text, { dynamic: quoted.dynamic, nested: quoted.nested });
    else {
      append(quoted.text);
      dynamic ||= quoted.dynamic;
      nested.push(...quoted.nested);
    }

    return quoted.endIndex + 1;
  };
  const readExpansion = (index: number, next: string): number => {
    // "$(...)" and "${name}" are a value inside the word they stand in.
    const closeIndex = findClose(command, index + 1);
    if (next === "(") nested.push(command.slice(index + 2, closeIndex));
    append(VALUE_PLACEHOLDER);
    dynamic = true;

    return closeIndex + 1;
  };
  const readGroup = (index: number, block: boolean): number => {
    const closeIndex = findClose(command, index);
    // "@{...}" and "@(...)" are one value with their sign.
    const hasSign = lastCharacter === "@";
    if (hasSign) word = word.slice(0, -1);
    endWord();
    push("group", command.slice(index + 1, closeIndex), { dynamic: true, block, hashtable: hasSign && block });

    return closeIndex + 1;
  };
  const readRedirect = (index: number): number => {
    // "2>" and "*>" name the stream in front of the sign.
    const stream = word.length === 1 && /[\d*]/u.test(firstCharacter) ? firstCharacter : "";
    if (stream.length > 0) word = "";
    endWord();
    const appendSign = command[index + 1] === ">" ? ">" : "";
    const mergeStart = index + 1 + appendSign.length;
    const merge = command[mergeStart] === "&" && /\d/u.test(command[mergeStart + 1] ?? "") ? `&${command[mergeStart + 1]}` : "";
    push("redirect", `${stream}>${appendSign}${merge}`);

    return mergeStart + merge.length;
  };
  const readWordCharacter = (character: string, index: number): number => {
    if (readQuoteKind(character) !== null) return readString(index);
    if (character === "=" && firstCharacter === "$" && !hasAssignment) {
      // "$x=command": the assignment sign stands alone, so the command after it is found.
      endWord();
      push("word", "=");
    } else if (/[\s)},]/u.test(character)) endWord();
    else {
      dynamic ||= character === "$";
      hasAssignment ||= character === "=";
      append(character);
    }

    return index + 1;
  };
  const readToken = (index: number): number => {
    const character = command[index] ?? "";
    const next = command[index + 1] ?? "";

    switch (character) {
      case "`":
        // A backtick before a line break continues the line. Otherwise it makes the next character plain.
        if (next === "\r" && command[index + 2] === "\n") return index + 3;
        if (next !== "\n") append(next);
        return index + 2;
      case "#":
        if (word.length === 0) return skipPowerShellComment(command, index, "\n");
        break;
      case "<":
        if (next === "#") return skipPowerShellComment(command, index + 2, "#>");
        break;
      case "@":
        if (readQuoteKind(next) !== null && isLineBreakAt(command, index + 2)) return readHereString(index, next);
        break;
      case "$":
        if (next === "(" || next === "{") return readExpansion(index, next);
        break;
      case "(":
      case "{": return readGroup(index, character === "{");
      case ">": return readRedirect(index);
      case ";":
      case "|":
      case "\n":
      case "&":
        endWord();
        push("end", character);
        return index + 1;
      default: break;
    }

    return readWordCharacter(character, index);
  };

  let index = 0;
  while (index < command.length) index = readToken(index);
  endWord();

  return tokens;
}

function skipPowerShellComment(command: string, start: number, terminator: "\n" | "#>"): number {
  const end = command.indexOf(terminator, start);
  if (end === -1) return command.length;

  // Keep the new line as the statement boundary, but skip a block comment's delimiter.
  return terminator === "\n" ? end : end + terminator.length;
}

// PowerShell reads the typographic quotes as the plain ones.
function readQuoteKind(character: string): "'" | '"' | null {
  if (character === "'" || (character >= "\u2018" && character <= "\u201B")) return "'";
  if (character === '"' || (character >= "\u201C" && character <= "\u201E")) return '"';

  return null;
}

function isLineBreakAt(command: string, index: number): boolean {
  return command[index] === "\n" || (command[index] === "\r" && command[index + 1] === "\n");
}

// Reads the string that opens at openIndex. A doubled quote is one quote. In a double-quoted string a backtick
// makes the next character plain, and "$" starts a variable or a subexpression.
function readQuoted(command: string, openIndex: number): { text: string; dynamic: boolean; nested: string[]; endIndex: number } {
  const quote = readQuoteKind(command[openIndex] ?? "");
  const nested: string[] = [];
  let text = "";
  let dynamic = false;
  let index = openIndex + 1;

  while (index < command.length) {
    const character = command[index] ?? "";
    const next = command[index + 1] ?? "";
    if (readQuoteKind(character) === quote) {
      if (readQuoteKind(next) !== quote) break;
      text += character;
      index += 2;
      continue;
    }
    if (quote === '"' && character === "`") {
      text += next;
      index += 2;
      continue;
    }
    if (quote === '"' && character === "$") {
      dynamic = true;
      if (next === "(") {
        const closeIndex = findClose(command, index + 1);
        nested.push(command.slice(index + 2, closeIndex));
        text += VALUE_PLACEHOLDER;
        index = closeIndex + 1;
        continue;
      }
    }
    text += character;
    index += 1;
  }

  return { text, dynamic, nested, endIndex: index };
}

// The code of every "$(...)" in the text of an expanding here-string.
function collectSubexpressions(text: string): string[] {
  const nested: string[] = [];

  let index = text.indexOf("$(");
  while (index !== -1) {
    const closeIndex = findClose(text, index + 1);
    nested.push(text.slice(index + 2, closeIndex));
    index = text.indexOf("$(", closeIndex + 1);
  }

  return nested;
}

// The index where the bracket or quote at openIndex closes, past the strings and brackets inside it. A
// subexpression inside a double-quoted string is code again, so a quote in it does not end the string.
function findClose(command: string, openIndex: number): number {
  const closers: string[] = [];

  let index = openIndex;
  while (index < command.length) {
    const context = closers.at(-1);
    const width = context === "'" || context === '"'
      ? advanceOverQuotedGroup(command, index, context, closers)
      : advanceOverGroup(command[index] ?? "", closers);
    if (closers.length === 0) return index + width - 1;

    index += width;
  }

  return command.length;
}

function advanceOverQuotedGroup(command: string, index: number, context: "'" | '"', closers: string[]): number {
  const character = command[index] ?? "";
  const next = command[index + 1] ?? "";
  if (readQuoteKind(character) === context) {
    if (readQuoteKind(next) === context) return 2;
    closers.pop();
  } else if (context === '"') {
    if (character === "`") return 2;
    if (character === "$" && next === "(") {
      closers.push(")");
      return 2;
    }
  }

  return 1;
}

function advanceOverGroup(character: string, closers: string[]): number {
  if (character === "`") return 2;

  const quote = readQuoteKind(character);
  if (quote !== null) closers.push(quote);
  else if (character === "(") closers.push(")");
  else if (character === "{") closers.push("}");
  else if (character === ")" || character === "}") closers.pop();

  return 1;
}
