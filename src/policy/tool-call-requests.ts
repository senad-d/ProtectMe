import { extractBashNetworkRequestCandidates, type BashNetworkRequestCandidate } from "./bash-url-extractor.ts";
import { extractPowerShellNetworkRequestCandidates } from "./powershell-scan.ts";

// Pi's two shell tools. Every other tool, a file tool included, names no request.
export function extractToolCallNetworkRequestCandidates(toolName: string, input: unknown): BashNetworkRequestCandidate[] {
  if (toolName !== "bash" && toolName !== "powershell") return [];

  const command = extractCommandString(input);
  if (!command) return [];

  return toolName === "powershell" ? extractPowerShellNetworkRequestCandidates(command) : extractBashNetworkRequestCandidates(command);
}

function extractCommandString(input: unknown): string | null {
  if (typeof input === "string") return input;
  if (typeof input !== "object" || input === null) return null;

  const command = (input as Record<string, unknown>).command;

  return typeof command === "string" ? command : null;
}
