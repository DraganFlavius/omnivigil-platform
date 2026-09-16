import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const lock = readFileSync(join(root, "pnpm-lock.yaml"), "utf8");

function parseLockPackages(lockfile) {
  const components = new Map();
  const packageBlock = /^ {2}(?:'([^']+)'|([^\s:]+)):$/gm;
  let match;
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

const components = parseLockPackages(lock);
const hex = createHash("sha256").update(lock).digest("hex");
const serial = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
const now = new Date().toISOString();

const cyclonedx = {
  bomFormat: "CycloneDX",
  specVersion: "1.6",
  serialNumber: `urn:uuid:${serial}`,
  version: 1,
  metadata: {
    timestamp: now,
    component: { type: "application", name: "omnivigil", version: "0.1.0" },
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
  name: "omnivigil-sbom",
  documentNamespace: `https://omnivigil.local/spdx/${serial}`,
  creationInfo: { created: now, creators: ["Tool: omnivigil-sbom-0.1.0"] },
  packages: [
    {
      name: "omnivigil",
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

mkdirSync(join(root, "sbom"), { recursive: true });
writeFileSync(join(root, "sbom", "cyclonedx.json"), JSON.stringify(cyclonedx, null, 2));
writeFileSync(join(root, "sbom", "spdx.json"), JSON.stringify(spdx, null, 2));
console.log(`SBOM wrote ${components.length} components (CycloneDX 1.6 + SPDX 2.3)`);
