import { makeFinding, sourceLoc } from "../findings.js";
import { NUCLEI_TEMPLATE_CATALOG } from "../rules/nuclei-templates.js";
import type { EngineFindingDraft, TraditionalScanInput } from "../types.js";

export { NUCLEI_TEMPLATE_CATALOG };

/** Passive DAST skeleton. Never contacts the target. */
export function dastSkeleton(input: TraditionalScanInput): EngineFindingDraft[] {
  if (!input.asset.baseUrl) return [];
  return [
    makeFinding({
      detectorId: "dast-coverage-gap",
      location: sourceLoc(`inventory://${input.asset.baseUrl}`, 1, 1),
      engines: ["omnivigil-dast"],
      evidence: {
        baseUrl: input.asset.baseUrl,
        nucleiTemplates: NUCLEI_TEMPLATE_CATALOG.map((t) => t.id),
        nuclei: "adapter-available-if-installed",
        zap: "passive-only-if-configured",
      },
      description: `Asset ${input.asset.name} is inventoried at ${input.asset.baseUrl}. OmniVigil does not send Nuclei/ZAP attack payloads. Provide sources or an OpenAPI document for high-confidence SAST/API analysis. Optional passive adapters run only when binaries are installed and explicitly enabled.`,
      recommendation:
        "Attach repository sources, OpenAPI, or IaC to this asset. If a ZAP or Nuclei worker is approved, enable passive mode only.",
    }),
  ];
}
