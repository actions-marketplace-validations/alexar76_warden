import type {
  McpServerRef,
  CapabilityBinding,
  PinStore,
  Severity,
  ToolDef,
  WardenFinding,
  WardenGate,
  WardenGateResult,
  WardenLogger,
  WardenPolicy,
  WardenVerdict,
} from "./types.js";
import { StaticScanGate, staticScanRulesetRef } from "./static-scan.js";
import { PinningGate, strictApproval } from "./pinning.js";
import type { ApproverSigner } from "./approver.js";
import { OriginGate } from "./origin.js";
import { ThreatFeed, ThreatGate } from "./threat-feed.js";
import { MalwareList, MalwareListGate } from "./malware-list.js";
import { classifyTools } from "./sandbox.js";
import { isSemanticallyClean, type ClassifierInspection } from "./classifier.js";
import { silentLogger } from "./logger.js";
import { displaySafe } from "./sanitize.js";

export {
  StaticScanGate,
  staticScanRuleset,
  staticScanRulesetRef,
  STATIC_SCAN_RULESET_VERSION,
} from "./static-scan.js";
export { inspectTools } from "./classifier.js";
export type { ClassifierOptions, ClassifierInspection, ClassifierFinding } from "./classifier.js";
export { PinningGate, canonicalToolsHash, tryCanonicalToolsHash, pinToolsHash, RFC8785_PIN_PREFIX, serverIdentityHash, UNCANONICAL_TOOLS_HASH } from "./pinning.js";
export { FilePinStore } from "./pin-store.js";
export { approvalStatement, approverKeyId, generateApproverKey, loadApproverKey, parseApprovers, readApprovers, signPin, verifyPinApproval, APPROVAL_STATEMENT } from "./approver.js";
export type { ApproverSigner, ApprovalCheck } from "./approver.js";
export { OriginGate } from "./origin.js";
export { ThreatFeed, ThreatGate, DEFAULT_FEED_MAX_AGE_MS, FEED_CLOCK_SKEW_MS } from "./threat-feed.js";
export { MalwareList, MalwareListGate, matchPackage, matchEntry, compareVersions } from "./malware-list.js";
export type { MalwareEntry, MalwareListSource, MalwareListStatus, MalwareMatch, MalwareMatchKind, MalwareRange, MalwareSource } from "./malware-list.js";
export { launchPackage } from "./launch-package.js";
export type { LaunchPackage, LaunchEcosystem } from "./launch-package.js";
export { EgressGuard, isSensitiveTool, classifyTools } from "./sandbox.js";
export { canonicalize, parseJsonStrict, CanonicalizationError, MAX_SAFE_JSON_INTEGER } from "./jcs.js";
export type { CanonicalizationCode } from "./jcs.js";
export type { StaticScanRule, StaticScanRuleset } from "./static-scan.js";
export type { ThreatFeedOptions } from "./threat-feed.js";
export { silentLogger } from "./logger.js";
export { displaySafe, DEFAULT_DISPLAY_MAX } from "./sanitize.js";
export { describeHintMoves, diffToolDefinitions, formatDefinitionDiff, hintMoves, hintsMovedAlone, wordDiff } from "./review-diff.js";
export { hintContradictions, hintContradictionFindings } from "./hint-claims.js";
export type { HintClaim, HintContradiction } from "./hint-claims.js";
export type { DefinitionDiff, ToolChange, FieldChange, HintMove, WordOp } from "./review-diff.js";
export { wildcardMatch } from "./glob.js";
// mcp-tool-set-digest/1: the set digests and the per-tool digests of section 9, for comparing with someone else
// (HISTOR's labels, an AMEP interpretation record) rather than with WARDEN's own pins.
export { contractDigest, extrasDigest, extrasObject, perToolContract, perToolExtras, perToolDigests, toolDigests, digestBytes, sameDigest, ToolSetDigestError, TOOL_SET_DIGEST_SPEC } from "./tool-set-digest.js";
export type { ToolDigests, PerToolValue } from "./tool-set-digest.js";
// Call records: which definition, hint included, a call relied on (opt-in; names and digests only).
export { callRecord, appendCallRecord, amepToolDigest, CALL_RECORD_TYPE, PER_TOOL_PROFILE } from "./call-record.js";
export type { CallRecord } from "./call-record.js";
export { checkAnswerConstraints } from "./flow-guard-constraints.js";
export { createAnswerGate } from "./answer-gate.js";
export type { AnswerGate, AnswerGateOptions, AnswerRule, AnswerRecord, AnswerScalar, AnswerCatalog, StructuredAnswer, AnswerGateCode, AnswerGateViolation, AnswerGateDecision, AnswerGateRequest, AnswerGateRunOptions, AnswerGateRunResult } from "./answer-gate.js";
export type { AnswerConstraintCheck, ConstraintEvidence, ConstraintViolation } from "./flow-guard-constraints.js";
export * from "./types.js";
export { Masker, MaskSession, MaskRefusal, parseMaskConfig, loadMaskConfig, withMaskNote, USER_ORIGIN } from "./mask.js";
export type { MaskConfig, MaskOverrides, MaskOrigin, MaskResult, RestoreResult, RestorePolicy, ClassPolicy } from "./mask.js";
export { PROFILES as MASK_PROFILES, PERSONAL_KINDS } from "./mask-detect.js";

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export interface WardenInit {
  gates: WardenGate[];
  policy: WardenPolicy;
  /** Where decisions are reported. Defaults to `silentLogger()`. */
  log?: WardenLogger;
}

export interface WardenCreateDeps {
  /** Local complete inspection; clears only readable BASE64_BLOB / structured quotation ambiguity on identical tools. */
  semanticReview?: ClassifierInspection;
  store: PinStore;
  policy: WardenPolicy;
  /**
   * The known-bad feed. Required, not defaulted: a `ThreatFeed` the host never
   * loaded still carries the built-in floor, but silently constructing one here
   * would hide from the host that no external intel is in play.
   */
  threatFeed: ThreatFeed;
  /**
   * Known-malicious npm and PyPI packages, checked against a stdio launch line before
   * anything starts. Undefined: the list shipped with this build. `null`: no list.
   */
  malwareList?: MalwareList | null;
  log?: WardenLogger;
}

/**
 * WARDEN — the MCP security firewall.
 *
 * Every MCP server is vetted through an ordered gate chain before its tools are
 * exposed to the agent: cheap static scanning first, then the known-bad threat
 * feed and the list of known-malicious npm and PyPI packages, then origin (declared by the operator, or offered by a remote catalog),
 * then drift/pinning. Findings accumulate across gates; the verdict is allow/block
 * plus a composite 0..1 safety score and a per-tool partition so a mostly-trusted
 * server can have one poisoned tool quarantined without severing the whole
 * connection.
 *
 * The score is WARDEN's OWN — the product of what each gate contributed, computed
 * from local facts. No reputation oracle is consulted and no socket is opened while
 * vetting. Slot three used to be a reputation gate that asked an oracle for a score
 * it had no data to compute; it is gone, and test/no-phantom-gate.test.ts fails if
 * anything like it comes back.
 */
export class Warden {
  private readonly gates: WardenGate[];
  private readonly policy: WardenPolicy;
  private readonly log: WardenLogger;

  constructor(init: WardenInit) {
    this.gates = [...init.gates];
    this.log = (init.log ?? silentLogger()).child("warden");
    this.policy = this.normalizePolicy(init.policy);
  }

  /**
   * Guard against config typos that silently disable blocking, on a COPY.
   *
   * If `blockAtSeverity` isn't a valid Severity key, `SEVERITY_RANK[bad]` is
   * undefined and every comparison `number >= undefined` is false — zero blocks,
   * zero warnings — so the value is repaired. Repairing it in place used to write
   * into the host's own policy object, which is both a surprise (their config
   * silently changes under them, and any other Warden sharing the object sees it)
   * and a crash: `Object.freeze(policy)` is a reasonable thing for a host to do,
   * and assigning to a frozen property throws a TypeError out of the constructor
   * under ESM strict mode. A firewall that refuses to be constructed because the
   * config was immutable is not a firewall.
   */
  private normalizePolicy(policy: WardenPolicy): WardenPolicy {
    const valid: Severity[] = ["info", "low", "medium", "high", "critical"];
    // An approvers list only means something if unsigned and automatic pins stop counting.
    if (policy.approvers?.length) policy = { ...policy, requireApproval: true };
    if (valid.includes(policy.blockAtSeverity)) return { ...policy };
    const fallback: Severity = "high";
    this.log.warn(
      `WARDEN: invalid blockAtSeverity "${displaySafe(policy.blockAtSeverity, 40)}" ` +
      `(expected one of ${valid.join(", ")}) — falling back to "${fallback}" to keep blocking enabled`,
    );
    return { ...policy, blockAtSeverity: fallback };
  }

  /** Build the standard gate chain: static → threat → known-malicious packages → origin → pinning. */
  static create(deps: WardenCreateDeps): Warden {
    const gates: WardenGate[] = [
      new StaticScanGate(deps.log, tool => isSemanticallyClean(deps.semanticReview, tool)),
      new ThreatGate(deps.threatFeed),
      ...(deps.malwareList === null ? [] : [new MalwareListGate(deps.malwareList)]),
      new OriginGate(),
      new PinningGate(deps.store),
    ];
    return new Warden({ gates, policy: deps.policy, log: deps.log });
  }

  /** Before tools/list, check the launch identity without comparing advertised tools to an empty list. */
  vetLaunch(server: McpServerRef): Promise<WardenVerdict> {
    return this.evaluateGates(server, [], true);
  }

  /** Vet a server and its advertised tools, stopping at the first fatal gate result. */
  vet(server: McpServerRef, tools: ToolDef[]): Promise<WardenVerdict> {
    return this.evaluateGates(server, tools, false);
  }

  private async evaluateGates(server: McpServerRef, tools: ToolDef[], launchOnly: boolean): Promise<WardenVerdict> {
    const findings: WardenFinding[] = [];
    const scores: number[] = [];
    let allow = true;
    let decidedBy: string | undefined;
    const blockThreshold = SEVERITY_RANK[this.policy.blockAtSeverity];

    for (const gate of this.gates) {
      if (launchOnly && gate instanceof StaticScanGate) continue;
      const result = await this.runGate(gate, server, tools, findings, launchOnly);
      findings.push(...result.findings);
      scores.push(clamp01(result.score));

      // Advisory findings never block, at any threshold — see WardenFinding.advisory.
      const tripped = result.findings.some(
        (f) => !f.advisory && SEVERITY_RANK[f.severity] >= blockThreshold,
      );
      if (result.fatal || tripped) {
        if (allow) {
          allow = false;
          decidedBy = gate.name;
        }
        if (result.fatal) {
          this.log.warn(`gate "${displaySafe(gate.name, 60)}" returned fatal for server ${displaySafe(server.id)}`);
          break; // short-circuit only on an explicit fatal
        }
      }
    }

    // Composite score: product of gate contributions (one bad gate drags it down).
    const score = scores.reduce((acc, s) => acc * s, 1);

    const { allowedTools, blockedTools } = !allow && this.policy.requireApproval
      ? { allowedTools: [], blockedTools: tools.map(t => t.name) }
      : this.partitionTools(tools, findings, blockThreshold);

    if (!allow) {
      this.log.warn(
        `BLOCK ${displaySafe(server.id)} (decidedBy=${displaySafe(decidedBy ?? "-", 60)}, ` +
          `score=${score.toFixed(3)}, findings=${findings.length})`,
      );
    } else {
      this.log.info(`ALLOW ${displaySafe(server.id)} (score=${score.toFixed(3)}, sensitive=${blockedTools.length === 0 ? this.sensitiveCount(tools) : "?"})`);
    }

    return {
      allow,
      score: clamp01(score),
      decidedBy,
      findings,
      allowedTools,
      blockedTools,
      rulesets: { staticScan: staticScanRulesetRef() },
      blockAtSeverity: this.policy.blockAtSeverity,
    };
  }

  /**
   * Preserve earlier findings when a gate throws. A failed pin check is fatal
   * whenever the operator requires drift protection or explicit approval.
   */
  private async runGate(
    gate: WardenGate,
    server: McpServerRef,
    tools: ToolDef[],
    prior: WardenFinding[],
    launchOnly: boolean,
  ): Promise<WardenGateResult> {
    try {
      const input = { server, tools, prior: [...prior], policy: this.policy };
      const result = launchOnly && gate instanceof PinningGate ? await gate.evaluateLaunch(input) : await gate.evaluate(input);
      // A third-party gate is not obliged to be well-behaved either.
      return {
        findings: Array.isArray(result?.findings) ? result.findings : [],
        score: typeof result?.score === "number" ? result.score : 0,
        ...(result?.fatal ? { fatal: true } : {}),
      };
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      this.log.error(`gate "${displaySafe(gate.name, 60)}" threw: ${displaySafe(detail, 300)}`);
      return {
        findings: [
          {
            gate: gate.name,
            severity: "high",
            code: "GATE_ERROR",
            message:
              `Gate "${displaySafe(gate.name, 60)}" failed to complete (${displaySafe(detail, 300)}), so this ` +
              `server was not checked by it.`,
          },
        ],
        score: 0,
        fatal: gate instanceof PinningGate && (this.policy.pinToolDefs || strictApproval(this.policy)),
      };
    }
  }

  /**
   * Record the user's approval: pin the current tool defs so future drift is
   * detected. Idempotent — re-approving just refreshes the snapshot.
   */
  async approve(server: McpServerRef, tools: ToolDef[], approvalMode: "operator" | "automatic" = "operator", signer?: ApproverSigner): Promise<void> {
    const pinning = this.gates.find((g): g is PinningGate => g instanceof PinningGate);
    if (!pinning) {
      this.log.warn("approve() called but no PinningGate in the chain; nothing to pin");
      return;
    }
    await pinning.pin(server, tools, approvalMode, signer);
    this.log.info(`pinned tool defs for ${displaySafe(server.id)} (${tools.length} tools)`);
  }

  /**
   * A tool is blocked if a finding naming it reaches the block threshold.
   * Sensitive tools (per policy) stay allowed but are surfaced as flagged so the
   * agent loop can demand per-call approval at run time.
   */
  private partitionTools(
    tools: ToolDef[],
    findings: WardenFinding[],
    blockThreshold: number,
  ): { allowedTools: string[]; blockedTools: string[] } {
    const blockedByFinding = new Set<string>();
    for (const f of findings) {
      if (f.advisory) continue; // report-only, never costs a tool
      if (f.tool && SEVERITY_RANK[f.severity] >= blockThreshold) blockedByFinding.add(f.tool);
    }

    const allowedTools: string[] = [];
    const blockedTools: string[] = [];
    for (const tool of tools) {
      if (blockedByFinding.has(tool.name)) blockedTools.push(tool.name);
      else allowedTools.push(tool.name);
    }
    return { allowedTools, blockedTools };
  }

  private sensitiveCount(tools: ToolDef[]): number {
    return classifyTools(tools, this.policy).sensitive.length;
  }
}

function clamp01(n: number): number {
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(1, n));
}
