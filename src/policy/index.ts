import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

export {
  SUPPORTED_BASH_NETWORK_CLIS,
  extractBashNetworkRequestCandidates,
  parseBashSegmentWords,
  splitBashCommandSegments,
  tokenizeBashSegment,
} from "./bash-url-extractor.ts";
export {
  buildProtectMeBlockReason,
  buildProtectMeConfigWriteFailedBlockReason,
  buildProtectMeDeniedBlockReason,
  buildProtectMeFirstBlockGuidance,
  buildProtectMePromptDeniedBlockReason,
  buildProtectMePromptErrorBlockReason,
  buildProtectMePromptUnavailableBlockReason,
  buildProtectMeProtectedFileBlockReason,
  buildProtectMeThreatListedBlockReason,
  buildProtectMeUnsupportedNetworkOptionBlockReason,
} from "./block-message.ts";
export {
  buildPublicSuffixHostWarning,
  isChildSubdomainHostKind,
  isExactOnlyHostKind,
  isIcannPublicSuffixDnsHost,
  isPublicSuffixDnsHost,
  isSingleLabelDnsHost,
  normalizeHostInput,
} from "./host-normalization.ts";
export {
  doesAllowEntryMatchHost,
  isHostAllowed,
  matchAllowedHost,
  normalizeAllowListEntries,
} from "./host-matcher.ts";
export { isIpInRange, overlapsNonPublicRange, parseCidr, parseIpAddress } from "./ip-ranges.ts";
export { extractPowerShellNetworkRequestCandidates } from "./powershell-scan.ts";
export { suggestCleanAllowListEntry } from "./prompt-suggestion.ts";
export { findProtectedFileInCommand, findProtectedFileInToolInput } from "./protected-files.ts";
export { extractToolCallNetworkRequestCandidates } from "./tool-call-requests.ts";
export { isReadOnlyRequest } from "./read-only-request.ts";
export type { BashNetworkRequestCandidate, BashRedirection, BashSegmentWords, SupportedBashNetworkCli } from "./bash-url-extractor.ts";
export type {
  HostNormalizationResult,
  HostNormalizationWarning,
  HostNormalizationWarningReason,
  NormalizedHostKind,
} from "./host-normalization.ts";
export type { HostMatchResult, NormalizedAllowListEntry, NormalizedAllowListResult } from "./host-matcher.ts";
export type { IpAddress, IpRange } from "./ip-ranges.ts";
export type { CleanPromptSuggestion, PromptSuggestionSource } from "./prompt-suggestion.ts";
export type { ProtectedFile, ProtectedFileContext, ProtectedFileMatch } from "./protected-files.ts";

/**
 * Register the ProtectMe policy helper module with the composition root.
 *
 * Bash request extraction, host normalization, allow-list matching, and prompt
 * suggestions are exposed as pure helpers above. This module has no Pi runtime
 * hooks to attach at startup.
 */
export function registerProtectMePolicy(_pi: ExtensionAPI) {
  // Policy helpers are imported by runtime modules; no Pi hooks are required here.
}
