import { worseSeverity } from "./severity.js";
import type { CorrelatedAttackPath, NormalizedFinding } from "./types.js";

/**
 * Builds directed narratives across engines/assets. Descriptive only — not an exploit chain.
 */
export function buildAttackGraphs(
  findings: NormalizedFinding[],
  enginePaths: CorrelatedAttackPath[] = [],
): CorrelatedAttackPath[] {
  const paths = [...enginePaths];
  const web3 = findings.find(
    (f) => f.detectorId === "cross-domain-web3-bridge" || /\b(ethers|viem|web3)\b/i.test(f.title + f.description),
  );
  const chain = findings.find((f) => f.engine === "blockchain" && (f.severity === "critical" || f.severity === "high"));
  if (web3 && chain) {
    paths.push({
      title: "Web frontend → smart contract (cross-domain narrative)",
      description:
        "The traditional application talks to a contract that already has high-severity blockchain findings. Combined impact is in scope for the owner. OmniVigil does not emit calldata or exploits.",
      severity: worseSeverity(web3.severity, chain.severity),
      detectorIds: [web3.detectorId, chain.detectorId],
      nodes: [
        { id: "web", label: web3.assetName, assetId: web3.assetId },
        { id: "wallet", label: "Wallet / web3 provider" },
        { id: "contract", label: chain.assetName, assetId: chain.assetId },
        { id: "finding", label: chain.title },
      ],
      edges: [
        { from: "web", to: "wallet", label: "dapp connect" },
        { from: "wallet", to: "contract", label: "user-signed tx" },
        { from: "contract", to: "finding", label: "known weakness" },
      ],
    });
  }
  const xss = findings.find((f) => f.detectorId === "xss-dom");
  const session = findings.find((f) => f.detectorId === "insecure-cookie" || f.detectorId === "session-fixation");
  if (xss) {
    paths.push({
      title: "Script injection to session impact (narrative)",
      description:
        "Untrusted HTML sinks can run script in the victim browser. If cookies lack HttpOnly, session theft is in scope. No payload is produced.",
      severity: xss.severity,
      detectorIds: [xss.detectorId, session?.detectorId].filter((x): x is string => Boolean(x)),
      nodes: [
        { id: "visitor", label: "Unauthenticated visitor" },
        { id: "xss", label: xss.title, assetId: xss.assetId },
        { id: "browser", label: "Victim browser" },
      ],
      edges: [
        { from: "visitor", to: "xss", label: "supplies input" },
        { from: "xss", to: "browser", label: "script in origin" },
      ],
    });
  }
  const idor = findings.find((f) => f.detectorId === "api-idor" || f.detectorId === "api-missing-auth");
  if (idor) {
    paths.push({
      title: "Broken object-level authorization (narrative)",
      description:
        "Missing authorization on identifier paths can expose another user's object. No exploit request is generated.",
      severity: idor.severity,
      detectorIds: [idor.detectorId],
      nodes: [
        { id: "caller", label: "Caller A" },
        { id: "api", label: idor.title, assetId: idor.assetId },
        { id: "object", label: "Object of user B" },
      ],
      edges: [
        { from: "caller", to: "api", label: "substitutes id" },
        { from: "api", to: "object", label: "no owner check" },
      ],
    });
  }
  return paths.slice(0, 24);
}
