import { makeFinding, sourceLoc } from "../findings.js";
import { clamp, scoreAgreement } from "../confidence.js";
import type {
  EngineAttackPath,
  EngineFindingDraft,
  TraditionalEngineId,
  TraditionalScanInput,
} from "../types.js";

export interface AgentContext {
  input: TraditionalScanInput;
  sourcePreview: string;
}

function enginesWithAi(engines: readonly TraditionalEngineId[]): TraditionalEngineId[] {
  const ai: TraditionalEngineId = "omnivigil-ai";
  return engines.includes(ai) ? [...engines] : [...engines, ai];
}

function bump(finding: EngineFindingDraft, delta: number, note: string): EngineFindingDraft {
  const confidence = scoreAgreement(finding.confidence, finding.engines.length, delta);
  return {
    ...finding,
    confidence,
    falsePositiveProbability: clamp(100 - confidence),
    engines: enginesWithAi(finding.engines),
    evidence: {
      ...finding.evidence,
      aiNotes: [...(Array.isArray(finding.evidence.aiNotes) ? (finding.evidence.aiNotes as string[]) : []), note],
    },
  };
}

export function staticAnalyst(findings: EngineFindingDraft[]): EngineFindingDraft[] {
  const byFamily = new Map<string, number>();
  for (const f of findings) {
    const fam = f.detectorId.split("-")[0] ?? f.detectorId;
    byFamily.set(fam, (byFamily.get(fam) ?? 0) + 1);
  }
  return findings.map((f) => {
    const fam = f.detectorId.split("-")[0] ?? f.detectorId;
    if ((byFamily.get(fam) ?? 0) > 1) return bump(f, 4, "cluster-agreement");
    return f;
  });
}

export function semanticReasoner(findings: EngineFindingDraft[], ctx: AgentContext): EngineFindingDraft[] {
  const type = ctx.input.asset.type;
  return findings.map((f) => {
    if (type === "api" && f.detectorId.startsWith("api-")) return bump(f, 6, "api-asset-semantics");
    if (
      type === "infrastructure" &&
      (f.detectorId.startsWith("k8s") ||
        f.detectorId.startsWith("terraform") ||
        f.detectorId.startsWith("dockerfile"))
    ) {
      return bump(f, 6, "iac-asset-semantics");
    }
    if (type === "web_app" && (f.detectorId === "xss-dom" || f.detectorId === "csrf-missing")) {
      return bump(f, 5, "web-app-semantics");
    }
    return f;
  });
}

export function attackerSimulator(findings: EngineFindingDraft[]): EngineAttackPath[] {
  const paths: EngineAttackPath[] = [];
  const xss = findings.find((f) => f.detectorId === "xss-dom");
  const cookie = findings.find((f) => f.detectorId === "insecure-cookie" || f.detectorId === "session-fixation");
  if (xss) {
    paths.push({
      title: "Script injection to session impact (narrative)",
      description:
        "An unauthenticated visitor who can influence the XSS sink may run script in the victim browser. If cookies lack HttpOnly, session theft is in scope. This is a threat narrative — OmniVigil does not emit a payload.",
      severity: xss.severity,
      detectorIds: [xss.detectorId, cookie?.detectorId].filter((x): x is string => Boolean(x)),
      nodes: [
        { id: "visitor", label: "Unauthenticated visitor" },
        { id: "xss", label: xss.title },
        { id: "browser", label: "Victim browser" },
        { id: "session", label: "Session or CSRF token" },
      ],
      edges: [
        { from: "visitor", to: "xss", label: "supplies input" },
        { from: "xss", to: "browser", label: "script in origin" },
        { from: "browser", to: "session", label: "reads cookies if permitted" },
      ],
    });
  }
  const ssrf = findings.find((f) => f.detectorId === "ssrf-url");
  if (ssrf) {
    paths.push({
      title: "Request-controlled URL to internal network (narrative)",
      description:
        "A caller who controls the outbound URL can aim the server at link-local or metadata endpoints. OmniVigil will not probe those hosts.",
      severity: ssrf.severity,
      detectorIds: [ssrf.detectorId],
      nodes: [
        { id: "caller", label: "Authenticated or public caller" },
        { id: "handler", label: "SSRF sink" },
        { id: "internal", label: "Internal/metadata URL" },
      ],
      edges: [
        { from: "caller", to: "handler", label: "URL parameter" },
        { from: "handler", to: "internal", label: "server-side fetch" },
      ],
    });
  }
  const idor = findings.find((f) => f.detectorId === "api-idor");
  const auth = findings.find((f) => f.detectorId === "api-missing-auth");
  if (idor || auth) {
    paths.push({
      title: "Broken object-level authorization (narrative)",
      description:
        "Missing security schemes on identifier paths allow callers to read or mutate another user's object if the implementation trusts the path id. No exploit request is generated.",
      severity: "high",
      detectorIds: [idor?.detectorId, auth?.detectorId].filter((x): x is string => Boolean(x)),
      nodes: [
        { id: "user-a", label: "Caller A" },
        { id: "api", label: "IDOR-shaped operation" },
        { id: "user-b", label: "Object of user B" },
      ],
      edges: [
        { from: "user-a", to: "api", label: "substitutes id" },
        { from: "api", to: "user-b", label: "no owner check" },
      ],
    });
  }
  return paths;
}

function stripCommentsAndStrings(code: string): string {
  return code
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/\/\/.*$/gm, " ")
    .replace(/#.*$/gm, " ");
}

export function businessLogicChecker(
  findings: EngineFindingDraft[],
  ctx: AgentContext,
): EngineFindingDraft[] {
  const extra: EngineFindingDraft[] = [];
  const stories = `${ctx.input.userStories ?? ""}\n${ctx.input.documentation ?? ""}`;
  const code = stripCommentsAndStrings(ctx.sourcePreview);
  if (/checkout|payment|transfer|wallet/i.test(stories) && /checkout|pay|transfer/i.test(code)) {
    if (!/idempotency|for update|serializable|SELECT FOR UPDATE|mutex|withTransaction/i.test(code)) {
      extra.push(
        makeFinding({
          detectorId: "business-race-condition",
          location: sourceLoc("user-stories", 1, 1),
          engines: ["omnivigil-ai"],
          evidence: { agent: "BusinessLogicChecker" },
          description:
            "Stories describe checkout/payment/transfer but the code snapshot has no idempotency key, row lock, or transaction boundary. Concurrent requests can double-spend.",
        }),
      );
    }
  }
  if (/order|fulfillment|shipment/i.test(stories) && /status\s*[:=]/.test(code)) {
    if (!/paid|cancelled|terminal|cannot transition/i.test(code)) {
      extra.push(
        makeFinding({
          detectorId: "business-incomplete-state-machine",
          location: sourceLoc("user-stories", 1, 1),
          engines: ["omnivigil-ai"],
          evidence: { agent: "BusinessLogicChecker" },
          description:
            "Order/fulfillment language exists without explicit terminal-state guards. Status values may skip capture or ship after cancel.",
        }),
      );
    }
  }
  return [...findings, ...extra];
}

export function runAiAgents(
  findings: EngineFindingDraft[],
  ctx: AgentContext,
): { findings: EngineFindingDraft[]; attackPaths: EngineAttackPath[] } {
  const clustered = staticAnalyst(findings);
  const semantic = semanticReasoner(clustered, ctx);
  const withBiz = businessLogicChecker(semantic, ctx);
  return { findings: withBiz, attackPaths: attackerSimulator(withBiz) };
}
