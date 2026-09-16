import { makeFinding, sourceLoc } from "../findings.js";
import type { EngineFindingDraft, SourceFile } from "../types.js";

const HIGH_RISK = new Set(["AGPL-3.0", "AGPL-3.0-only", "GPL-3.0", "GPL-3.0-only", "SSPL-1.0"]);
const MEDIUM_RISK = new Set(["LGPL-3.0", "LGPL-2.1", "GPL-2.0", "Commons-Clause"]);

function licensesIn(content: string): string[] {
  const found: string[] = [];
  const jsonLicense = content.match(/"license"\s*:\s*"([^"]+)"/);
  if (jsonLicense?.[1]) found.push(jsonLicense[1]);
  for (const id of [...HIGH_RISK, ...MEDIUM_RISK]) {
    if (content.includes(id)) found.push(id);
  }
  return [...new Set(found)];
}

export function scanLicenses(files: SourceFile[]): EngineFindingDraft[] {
  const findings: EngineFindingDraft[] = [];
  for (const file of files) {
    const base = file.path.replace(/\\/g, "/").split("/").pop() ?? file.path;
    if (
      base !== "package.json" &&
      !base.toLowerCase().includes("license") &&
      base !== "pyproject.toml" &&
      base !== "go.mod"
    ) {
      continue;
    }
    const ids = licensesIn(file.content);
    for (const id of ids) {
      const high = HIGH_RISK.has(id);
      const medium = MEDIUM_RISK.has(id);
      if (!high && !medium) continue;
      findings.push(
        makeFinding({
          detectorId: "sca-license-risk",
          location: sourceLoc(file.path, 1, 1),
          engines: ["omnivigil-sca"],
          severity: high ? "high" : "medium",
          evidence: { spdx: id },
          description: `${file.path} declares ${id}, which is typically incompatible with closed-source distribution without legal review.`,
          recommendation:
            "Have counsel review copyleft obligations, or replace the component with a permissively licensed equivalent.",
        }),
      );
    }
  }
  return findings;
}
