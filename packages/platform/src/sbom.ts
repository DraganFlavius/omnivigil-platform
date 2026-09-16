import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

export interface SbomComponent {
  name: string;
  version: string;
  purl: string;
}

export interface GeneratedSbom {
  cyclonedx: Record<string, unknown>;
  spdx: Record<string, unknown>;
  components: SbomComponent[];
}

function parseLockPackages(lockfile: string): SbomComponent[] {
  const components = new Map<string, SbomComponent>();
  const packageBlock = /^ {2}(?:'([^']+)'|([^\s:]+)):$/gm;
  let match: RegExpExecArray | null;
  while ((match = packageBlock.exec(lockfile))) {
    const spec = match[1] ?? match[2];
    if (!spec || spec.startsWith(".") || spec.startsWith("file:")) continue;
    const lastAt = spec.lastIndexOf("@");
    if (lastAt <= 0) continue;
    const name = spec.slice(0, lastAt);
    const version = spec.slice(lastAt + 1);
    if (!name || !version || version.includes("/")) continue;
    const purl = `pkg:npm/${name.replace(/^@/, "%40")}@${version}`;
    components.set(`${name}@${version}`, { name, version, purl });
  }
  return [...components.values()].sort((a, b) => a.name.localeCompare(b.name));
}

export function generateSbomFromLockfile(lockfileContents: string, rootName = "omnivigil"): GeneratedSbom {
  const components = parseLockPackages(lockfileContents);
  const hex = createHash("sha256").update(lockfileContents).digest("hex");
  const serial = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
  const now = new Date().toISOString();
  const cyclonedx = {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${serial}`,
    version: 1,
    metadata: {
      timestamp: now,
      component: { type: "application", name: rootName, version: "0.1.0" },
    },
    components: components.map((c) => ({
      type: "library",
      name: c.name,
      version: c.version,
      purl: c.purl,
      bomRef: c.purl,
    })),
  };
  const spdx = {
    spdxVersion: "SPDX-2.3",
    dataLicense: "CC0-1.0",
    SPDXID: "SPDXRef-DOCUMENT",
    name: `${rootName}-sbom`,
    documentNamespace: `https://omnivigil.local/spdx/${serial}`,
    creationInfo: { created: now, creators: ["Tool: omnivigil-sbom-0.1.0"] },
    packages: [
      {
        name: rootName,
        SPDXID: "SPDXRef-Package-omnivigil",
        downloadLocation: "NOASSERTION",
        filesAnalyzed: false,
        versionInfo: "0.1.0",
      },
      ...components.map((c, i) => ({
        name: c.name,
        SPDXID: `SPDXRef-Package-${i}`,
        downloadLocation: "NOASSERTION",
        filesAnalyzed: false,
        versionInfo: c.version,
        externalRefs: [{ referenceCategory: "PACKAGE-MANAGER", referenceType: "purl", referenceLocator: c.purl }],
      })),
    ],
  };
  return { cyclonedx, spdx, components };
}

export function generateSbomFromWorkspace(rootDir = process.cwd()): GeneratedSbom {
  const lockPath = resolve(rootDir, "pnpm-lock.yaml");
  const contents = readFileSync(lockPath, "utf8");
  return generateSbomFromLockfile(contents);
}
