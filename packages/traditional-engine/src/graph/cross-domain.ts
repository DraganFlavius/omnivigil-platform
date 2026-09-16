import { worseSeverity } from "../confidence.js";
import { makeFinding, sourceLoc } from "../findings.js";
import type {
  EngineAttackPath,
  EngineFindingDraft,
  RelatedBlockchainFinding,
  RelatedContractRef,
  SourceFile,
} from "../types.js";

export function correlateCrossDomain(
  files: SourceFile[],
  contracts: RelatedContractRef[] = [],
  blockchainFindings: RelatedBlockchainFinding[] = [],
): { findings: EngineFindingDraft[]; paths: EngineAttackPath[] } {
  const blob = files.map((f) => f.content).join("\n");
  const usesWeb3 = /\b(ethers|viem|web3|window\.ethereum)\b/.test(blob);
  const findings: EngineFindingDraft[] = [];
  const paths: EngineAttackPath[] = [];
  if (!usesWeb3) return { findings, paths };

  const file = files.find((f) => /\b(ethers|viem|web3)\b/.test(f.content)) ?? files[0];
  const highChain = blockchainFindings.filter(
    (f) => f.severity === "critical" || f.severity === "high",
  );
  if (highChain.length > 0 || contracts.length > 0) {
    findings.push(
      makeFinding({
        detectorId: "cross-domain-web3-bridge",
        location: sourceLoc(file?.path ?? "web3.ts", 1, 4),
        engines: ["omnivigil-graph"],
        evidence: {
          contracts: contracts.map((c) => c.address),
          blockchainTitles: highChain.map((f) => f.title),
        },
        description: `The traditional application instantiates a web3 client while the same project has ${highChain.length} high/critical blockchain findings${
          contracts[0] ? ` and contract ${contracts[0].address}` : ""
        }. A compromised frontend can drive a vulnerable contract (or vice versa).`,
        recommendation:
          "Treat the web app and contract as one trust boundary: lock down wallet connection UX, restrict privileged contract entry points, and re-scan both engines after fixes.",
      }),
    );
    const severity = highChain.reduce(
      (s, f) => worseSeverity(s, f.severity),
      findings[0]?.severity ?? "high",
    );
    paths.push({
      title: "Web frontend → smart contract (cross-domain narrative)",
      description:
        "A user of the web application can reach wallet/contract calls. Blockchain-engine findings on those contracts raise the combined impact. Descriptive only — no calldata is produced.",
      severity,
      detectorIds: ["cross-domain-web3-bridge", ...highChain.map((f) => f.detectorId).filter((x): x is string => Boolean(x))],
      nodes: [
        { id: "web", label: "Web/API asset" },
        { id: "wallet", label: "Wallet / web3 provider" },
        { id: "contract", label: contracts[0]?.name ?? "Contract asset" },
        { id: "finding", label: highChain[0]?.title ?? "Blockchain finding" },
      ],
      edges: [
        { from: "web", to: "wallet", label: "dapp connect" },
        { from: "wallet", to: "contract", label: "user-signed tx" },
        { from: "contract", to: "finding", label: "known weakness" },
      ],
    });
  }
  return { findings, paths };
}

export function extraAttackPaths(findings: EngineFindingDraft[]): EngineAttackPath[] {
  const iac = findings.filter((f) => f.detectorId === "k8s-privileged" || f.detectorId === "secrets-hardcoded");
  if (iac.length < 2) return [];
  return [
    {
      title: "Privileged workload plus embedded secret (narrative)",
      description:
        "A privileged container that also embeds credentials expands blast radius if the workload is compromised. Tighten the pod security context and rotate secrets. Not an exploit chain.",
      severity: "high",
      detectorIds: iac.map((f) => f.detectorId),
      nodes: iac.map((f, i) => ({ id: `i${i}`, label: f.title })),
      edges: iac.slice(1).map((_, i) => ({ from: `i${i}`, to: `i${i + 1}`, label: "amplifies" })),
    },
  ];
}
