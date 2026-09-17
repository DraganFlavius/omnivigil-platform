import type { EngineAttackPath, EngineFindingDraft, EngineId, ProtocolKind } from "../types.js";
import { capUnverifiedParserConfidence, clamp, scoreAgreement } from "../confidence.js";
import { makeFinding, sourceLoc } from "../findings.js";

export interface AgentContext {
  protocol: ProtocolKind;
  contractNames: string[];
  sourcePreview: string;
}

export interface AgentRun {
  findings: EngineFindingDraft[];
  attackPaths: EngineAttackPath[];
  notes: string[];
}

function enginesWithAi(engines: readonly EngineId[]): EngineId[] {
  const ai: EngineId = "omnivigil-ai";
  return engines.includes(ai) ? [...engines] : [...engines, ai];
}

function bump(finding: EngineFindingDraft, delta: number, note: string): EngineFindingDraft {
  const engines = enginesWithAi(finding.engines);
  const confidence = capUnverifiedParserConfidence(
    scoreAgreement(finding.confidence, finding.engines.length, delta),
    engines,
    typeof finding.evidence.parser === "string" ? finding.evidence.parser : undefined,
  );
  return {
    ...finding,
    confidence,
    falsePositiveProbability: clamp(100 - confidence),
    engines,
    evidence: {
      ...finding.evidence,
      aiNotes: [...(Array.isArray(finding.evidence.aiNotes) ? (finding.evidence.aiNotes as string[]) : []), note],
    },
  };
}

/** Clusters duplicates and raises confidence when independent detectors agree. */
export function staticAnalyst(findings: EngineFindingDraft[]): { findings: EngineFindingDraft[]; notes: string[] } {
  const notes: string[] = [];
  const byFamily = new Map<string, EngineFindingDraft[]>();
  for (const finding of findings) {
    const family = finding.detectorId.split("-")[0] ?? finding.detectorId;
    const list = byFamily.get(family) ?? [];
    list.push(finding);
    byFamily.set(family, list);
  }
  const out = findings.map((finding) => {
    const family = finding.detectorId.split("-")[0] ?? finding.detectorId;
    const peers = byFamily.get(family) ?? [];
    if (peers.length > 1 && finding.engines.length >= 1) {
      notes.push(`StaticAnalyst: ${family} reported ${peers.length} related findings.`);
      return bump(finding, 4, "cluster-agreement");
    }
    return finding;
  });
  return { findings: out, notes };
}

/** Maps findings onto protocol business meaning. */
export function semanticReasoner(
  findings: EngineFindingDraft[],
  ctx: AgentContext,
): { findings: EngineFindingDraft[]; notes: string[] } {
  const notes: string[] = [`SemanticReasoner classified protocol as ${ctx.protocol}.`];
  const out = findings.map((finding) => {
    if (ctx.protocol === "vault" && finding.detectorId === "donation-attack") {
      return bump(finding, 8, "vault-share-inflation-semantics");
    }
    if (ctx.protocol === "amm" && finding.detectorId === "oracle-manipulation") {
      return bump(finding, 8, "amm-spot-price-as-oracle");
    }
    if (ctx.protocol === "lending" && finding.detectorId === "oracle-manipulation") {
      return bump(finding, 10, "lending-liquidation-oracle");
    }
    if (finding.detectorId === "rug-pull-pattern" && ctx.protocol === "token") {
      return bump(finding, 6, "token-admin-honeypot-semantics");
    }
    return {
      ...finding,
      evidence: { ...finding.evidence, protocol: ctx.protocol },
    };
  });
  return { findings: out, notes };
}

/**
 * Describes how an unprivileged actor could *approach* a weakness.
 * Never emits calldata, payloads, or executable exploit steps.
 */
export function attackerSimulator(
  findings: EngineFindingDraft[],
  ctx: AgentContext,
): { attackPaths: EngineAttackPath[]; notes: string[] } {
  const notes = [
    "AttackerSimulator produces owner-facing narratives only. Exploit generation is disabled.",
  ];
  const attackPaths: EngineAttackPath[] = [];
  const reent = findings.find((f) => f.detectorId.startsWith("reentrancy"));
  const access = findings.find((f) => f.detectorId === "access-control-missing");
  if (reent) {
    attackPaths.push({
      title: "Unprivileged caller → stale accounting → value extraction (narrative)",
      description: `On ${ctx.contractNames.join(", ") || "the contract"}, a public function performs an external call before storage is consistent (${reent.title}). An untrusted callee could re-enter while balances still look funded. This is a threat narrative for the owner, not a proof-of-concept.`,
      severity: reent.severity,
      detectorIds: [reent.detectorId],
      nodes: [
        { id: "unauth", label: "Unauthenticated caller" },
        { id: "entry", label: String(reent.evidence.functionName ?? "public function") },
        { id: "callback", label: "Untrusted external call" },
        { id: "impact", label: "Stale balances / funds at risk" },
      ],
      edges: [
        { from: "unauth", to: "entry", label: "invokes" },
        { from: "entry", to: "callback", label: "calls out" },
        { from: "callback", to: "entry", label: "re-enters" },
        { from: "entry", to: "impact", label: "effects delayed" },
      ],
    });
  }
  if (access) {
    attackPaths.push({
      title: "Missing authorization on privileged entry (narrative)",
      description: `A privileged function (${String(access.evidence.functionName ?? access.title)}) does not check the caller. Any address could invoke mint, upgrade, or ownership-changing logic. OmniVigil will not construct the calling transaction.`,
      severity: access.severity,
      detectorIds: [access.detectorId],
      nodes: [
        { id: "anyone", label: "Any address" },
        { id: "fn", label: String(access.evidence.functionName ?? "privileged fn") },
        { id: "admin", label: "Admin-equivalent effect" },
      ],
      edges: [
        { from: "anyone", to: "fn", label: "no access check" },
        { from: "fn", to: "admin", label: "state change" },
      ],
    });
  }
  return { attackPaths, notes };
}

/** Protocol-specific business-logic checks that static pattern tools under-index. */
export function businessLogicChecker(
  findings: EngineFindingDraft[],
  ctx: AgentContext,
): { findings: EngineFindingDraft[]; notes: string[] } {
  const notes: string[] = [];
  const extra: EngineFindingDraft[] = [];
  const src = ctx.sourcePreview;
  if (ctx.protocol === "vault" && /totalSupply\(\)\s*==\s*0/.test(src) && /deposit/.test(src)) {
    extra.push(
      makeFinding({
        detectorId: "donation-attack",
        location: sourceLoc("business-logic", 1, 1),
        engines: ["omnivigil-ai"],
        title: "First-depositor exchange-rate ambiguity",
        description:
          "BusinessLogicChecker: vault deposit path special-cases empty supply. Without dead shares or a virtual offset, the first depositor can donate and skew the rate for the next user.",
        evidence: { agent: "BusinessLogicChecker" },
      }),
    );
    notes.push("BusinessLogicChecker flagged first-depositor vault semantics.");
  }
  if (ctx.protocol === "amm" && /\bskim\s*\(/.test(src) && !/onlyOwner|onlyOperator/.test(src)) {
    extra.push(
      makeFinding({
        detectorId: "fork-vulnerable-pattern",
        location: sourceLoc("business-logic", 1, 1),
        engines: ["omnivigil-ai"],
        title: "Unrestricted skim on AMM fork",
        description:
          "BusinessLogicChecker: skim() is present without an obvious operator restriction. Donated tokens can be siphoned, or fee-on-transfer accounting can break K.",
        evidence: { agent: "BusinessLogicChecker" },
      }),
    );
  }
  if (ctx.protocol === "lending" && findings.some((f) => f.detectorId === "oracle-manipulation")) {
    extra.push(
      makeFinding({
        detectorId: "oracle-manipulation",
        location: sourceLoc("business-logic", 1, 1),
        engines: ["omnivigil-ai"],
        title: "Liquidation uses manipulable price",
        description:
          "BusinessLogicChecker: lending liquidations combined with a spot/stale oracle allow same-block collateral distortion. Confirm health-factor math independently of the DEX reserve.",
        evidence: { agent: "BusinessLogicChecker" },
      }),
    );
  }
  return { findings: [...findings, ...extra], notes };
}

export function runAiAgents(
  findings: EngineFindingDraft[],
  ctx: AgentContext,
): AgentRun {
  const staticResult = staticAnalyst(findings);
  const semantic = semanticReasoner(staticResult.findings, ctx);
  const business = businessLogicChecker(semantic.findings, ctx);
  const attacker = attackerSimulator(business.findings, ctx);
  return {
    findings: business.findings,
    attackPaths: attacker.attackPaths,
    notes: [...staticResult.notes, ...semantic.notes, ...business.notes, ...attacker.notes],
  };
}
