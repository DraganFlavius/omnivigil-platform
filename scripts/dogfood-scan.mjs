/**
 * Dogfood: run OmniVigil engines against this repository (owner-only, no exploits).
 * Requires packages to be built (`pnpm build` or turbo test's ^build).
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

async function load(pkg) {
  const url = pathToFileURL(join(root, "packages", pkg, "dist", "index.js")).href;
  return import(url);
}

const chainFx = join(root, "packages", "blockchain-engine", "fixtures", "contracts");
const tradFx = join(root, "packages", "traditional-engine", "fixtures");
const coreSrc = join(root, "packages", "core", "src", "rbac.ts");

const { BlockchainEngine } = await load("blockchain-engine");
const { TraditionalEngine } = await load("traditional-engine");

const chain = new BlockchainEngine({ skipExternalTools: true });
const trad = new TraditionalEngine({ skipExternalTools: true });

const vault = await chain.scan({
  asset: {
    name: "self-dogfood-vault",
    chainId: 1,
    address: "0x0000000000000000000000000000000000000001",
    vm: "evm",
  },
  sources: [
    {
      path: "ReentrancyVulnerable.sol",
      content: readFileSync(join(chainFx, "ReentrancyVulnerable.sol"), "utf8"),
    },
  ],
});

const portal = await trad.scan({
  asset: { name: "self-dogfood-core", type: "repository" },
  sources: [
    { path: "packages/core/src/rbac.ts", content: readFileSync(coreSrc, "utf8") },
    { path: "app.ts", content: readFileSync(join(tradFx, "app.ts"), "utf8") },
  ],
});

const chainIds = [...new Set(vault.findings.map((f) => f.detectorId))];
const tradIds = [...new Set(portal.findings.map((f) => f.detectorId))];
if (!chainIds.includes("reentrancy-cei")) {
  throw new Error(`dogfood blockchain missed reentrancy-cei: ${chainIds.join(",")}`);
}
if (!tradIds.includes("ssrf-url")) {
  throw new Error(`dogfood traditional missed ssrf-url: ${tradIds.join(",")}`);
}
const blob = JSON.stringify({ chainIds, tradIds });
if (/exploit payload/i.test(blob)) {
  throw new Error("dogfood output contained exploit payload text");
}
console.log(
  JSON.stringify(
    {
      ok: true,
      blockchainFindings: vault.findings.length,
      traditionalFindings: portal.findings.length,
      chainIds,
      tradIds: tradIds.slice(0, 12),
    },
    null,
    2,
  ),
);
