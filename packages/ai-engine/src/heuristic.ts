import type { Severity } from "@omnivigil/core";
import type {
  AttackerSimulatorOutput,
  RemediationOutput,
  SemanticReasonerOutput,
  StaticAnalystOutput,
} from "./schemas.js";
import { detectorFamily, fileContext, isFixturePath } from "./keys.js";
import type { RawFinding } from "./types.js";

export interface AnalystFinding {
  key: string;
  detectorId: string;
  severity: Severity;
  confidence: number;
  cweIds: string[];
  title: string;
  engines: string[];
  location: RawFinding["location"];
  description: string;
  evidence?: Record<string, unknown>;
  assetId: string;
  assetName: string;
  engine: RawFinding["engine"];
}

function asFindings(payload: unknown): AnalystFinding[] {
  const body = (payload ?? {}) as { findings?: AnalystFinding[] };
  return (body.findings ?? []).map((finding) => ({
    ...finding,
    engines: finding.engines ?? [],
    cweIds: finding.cweIds ?? [],
  }));
}

function worse(a: Severity, b: Severity): Severity {
  const rank: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  return (rank[a] ?? 0) >= (rank[b] ?? 0) ? a : b;
}

export function heuristicStaticAnalyst(findings: AnalystFinding[]): StaticAnalystOutput {
  const drop: StaticAnalystOutput["drop"] = [];
  const kept: AnalystFinding[] = [];
  const seen = new Map<string, AnalystFinding>();

  for (const finding of findings) {
    const informational = finding.severity === "info" && finding.cweIds.length === 0;
    if (informational) {
      drop.push({
        key: finding.key,
        reason: "Informational scanner noise without a CWE mapping.",
        category: "informational_noise",
      });
      continue;
    }
    const prior = seen.get(finding.key);
    if (prior) {
      drop.push({
        key: finding.key,
        reason: "Duplicate fingerprint of an existing finding.",
        category: "duplicate",
      });
      if (finding.confidence > prior.confidence) seen.set(finding.key, finding);
      continue;
    }
    seen.set(finding.key, finding);
    kept.push(finding);
  }

  const groups = new Map<string, AnalystFinding[]>();
  for (const finding of kept) {
    const groupKey = `${finding.assetId}|${detectorFamily(finding.detectorId)}|${fileContext(finding.location)}`;
    const list = groups.get(groupKey) ?? [];
    list.push(finding);
    groups.set(groupKey, list);
  }

  const clusters: StaticAnalystOutput["clusters"] = [];
  for (const [key, members] of groups) {
    const representative = members.reduce((best, item) => (item.confidence > best.confidence ? item : best), members[0]!);
    clusters.push({
      key,
      memberKeys: members.map((m) => m.key),
      representativeKey: representative.key,
      reason: `Grouped ${members.length} finding(s) by detector family and file/contract context.`,
    });
  }

  return { clusters, drop };
}

export function heuristicSemanticReasoner(findings: AnalystFinding[], documentation = ""): SemanticReasonerOutput {
  const doc = documentation.toLowerCase();
  return {
    assessments: findings.map((finding) => {
      const fixture = isFixturePath(finding.location);
      const engines = (finding.engines ?? []).length;
      let score = Math.max(0, Math.min(1, finding.confidence / 100));
      const protectedBy: string[] = [];
      const haystack = `${finding.description} ${finding.title} ${JSON.stringify(finding.evidence ?? {})} ${doc}`;
      if (/\b(auth(entication|orization)? middleware|requireAuth|csrf|allowlist)\b/i.test(haystack)) {
        score = Math.max(0.1, score - 0.2);
        protectedBy.push("upstream-auth-control");
      }
      if (engines > 1) score = Math.min(1, score + 0.08);
      if (fixture) {
        return {
          key: finding.key,
          reachable: false,
          confidenceScore: Math.min(score, 0.2),
          falsePositive: true,
          reasoning: "Location is a test/fixture path; treat as non-production unless the owner confirms otherwise.",
          protectedBy: ["test-harness"],
        };
      }
      return {
        key: finding.key,
        reachable: protectedBy.length === 0,
        confidenceScore: Math.round(score * 100) / 100,
        falsePositive: false,
        reasoning: protectedBy.length
          ? "Adjacent controls may reduce reachability; owner should verify the control is enforced on this path."
          : "No conflicting control found in provided context; treat as reachable for the asset owner.",
        protectedBy,
      };
    }),
  };
}

export function heuristicAttackerSimulator(findings: AnalystFinding[]): AttackerSimulatorOutput {
  const paths: AttackerSimulatorOutput["paths"] = [];
  const xss = findings.find((f) => f.detectorId === "xss-dom");
  const session = findings.find((f) => f.detectorId === "insecure-cookie" || f.detectorId === "session-fixation");
  const idor = findings.find((f) => f.detectorId === "api-idor" || f.detectorId === "api-missing-auth");
  const chain = findings.find((f) => f.engine === "blockchain" && (f.severity === "critical" || f.severity === "high"));
  const web = findings.find((f) => f.engine === "traditional");

  if (xss) {
    paths.push({
      title: "Script injection to session impact (narrative)",
      description:
        "Untrusted HTML sinks can run script in the victim browser. OmniVigil does not emit payloads. Owner should neutralize the sink.",
      severity: xss.severity,
      findingKeys: [xss.key, session?.key].filter((k): k is string => Boolean(k)),
      nodes: [
        { id: "visitor", label: "Unauthenticated visitor" },
        { id: "xss", label: xss.title, findingId: xss.key, assetId: xss.assetId },
        { id: "browser", label: "Victim browser" },
      ],
      edges: [
        { from: "visitor", to: "xss", label: "supplies untrusted input" },
        { from: "xss", to: "browser", label: "script in origin (narrative)" },
      ],
    });
  }

  if (web && chain) {
    paths.push({
      title: "Traditional app → smart contract (cross-domain narrative)",
      description:
        "A traditional-application weakness can be chained with a high-severity contract finding when the dapp can submit owner-signed transactions. Descriptive only; no calldata is produced.",
      severity: worse(web.severity, chain.severity),
      findingKeys: [web.key, chain.key],
      nodes: [
        { id: "web", label: web.assetName, assetId: web.assetId, findingId: web.key },
        { id: "wallet", label: "Wallet / web3 provider" },
        { id: "contract", label: chain.assetName, assetId: chain.assetId, findingId: chain.key },
      ],
      edges: [
        { from: "web", to: "wallet", label: "dapp connect" },
        { from: "wallet", to: "contract", label: "user-signed transaction" },
      ],
    });
  }

  if (idor) {
    paths.push({
      title: "Broken object-level authorization (narrative)",
      description:
        "Missing authorization on identifier paths can expose another user's object. No exploit request is generated.",
      severity: idor.severity,
      findingKeys: [idor.key],
      nodes: [
        { id: "caller", label: "Caller A" },
        { id: "api", label: idor.title, assetId: idor.assetId, findingId: idor.key },
        { id: "object", label: "Object of user B" },
      ],
      edges: [
        { from: "caller", to: "api", label: "substitutes object id" },
        { from: "api", to: "object", label: "no owner check" },
      ],
    });
  }

  return { paths: paths.slice(0, 24) };
}

const DIFFS: Record<string, string> = {
  "xss-dom": `--- a/app.ts
+++ b/app.ts
@@ -1,3 +1,3 @@
-el.innerHTML = userInput;
+el.textContent = userInput;
`,
  "ssrf-url": `--- a/fetch.ts
+++ b/fetch.ts
@@ -1,3 +1,6 @@
+const allowed = new Set(["https://api.partner.example"]);
 const target = new URL(input);
+if (!allowed.has(target.origin)) throw new Error("url not allowlisted");
 await fetch(target);
`,
  "sql-concat": `--- a/query.ts
+++ b/query.ts
@@ -1,2 +1,2 @@
-await db.query("SELECT id FROM users WHERE id = " + userId);
+await db.query("SELECT id FROM users WHERE id = $1", [userId]);
`,
  "reentrancy-cei": `--- a/Vault.sol
+++ b/Vault.sol
@@ -1,5 +1,5 @@
- (bool ok,) = msg.sender.call{value: amount}("");
- require(ok);
- balances[msg.sender] = 0;
+ balances[msg.sender] = 0;
+ (bool ok,) = msg.sender.call{value: amount}("");
+ require(ok);
`,
  "api-idor": `--- a/orders.ts
+++ b/orders.ts
@@ -1,3 +1,4 @@
-const row = await db.order.findFirst({ where: { id } });
+const row = await db.order.findFirst({ where: { id, ownerId: req.user.id } });
+if (!row) return res.status(404).end();
`,
};

export function heuristicRemediation(findings: AnalystFinding[]): RemediationOutput {
  const criticalityFor = (severity: Severity): number =>
    severity === "critical" ? 10 : severity === "high" ? 8 : severity === "medium" ? 5 : severity === "low" ? 3 : 1;

  return {
    remediations: findings.map((finding) => {
      const patch =
        DIFFS[finding.detectorId] ??
        Object.entries(DIFFS).find(([id]) => finding.detectorId.startsWith(id.split("-")[0] ?? id))?.[1] ??
        null;
      return {
        key: finding.key,
        criticality: criticalityFor(finding.severity),
        ownerSteps: [
          `Assign an owner for ${finding.detectorId} on ${finding.assetName}.`,
          finding.detectorId === "dast-coverage-gap"
            ? "Attach sources or an OpenAPI document; do not enable live attack DAST."
            : "Apply the defensive patch (or equivalent control) in the owning repository.",
          "Add a regression test and re-scan. OmniVigil does not supply exploit code.",
        ],
        patchSnippet: patch,
        unifiedDiff: Boolean(patch),
        reasoning: "Defensive owner-applied control. No exploit payload is included.",
      };
    }),
  };
}

export function heuristicFor(agent: "StaticAnalyst" | "SemanticReasoner" | "AttackerSimulator" | "BusinessLogicChecker", payload: unknown): unknown {
  const body = (payload ?? {}) as { documentation?: string };
  const findings = asFindings(payload);
  if (agent === "StaticAnalyst") return heuristicStaticAnalyst(findings);
  if (agent === "SemanticReasoner") return heuristicSemanticReasoner(findings, body.documentation);
  if (agent === "AttackerSimulator") return heuristicAttackerSimulator(findings);
  return heuristicRemediation(findings);
}
