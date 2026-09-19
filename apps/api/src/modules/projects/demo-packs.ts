import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import type { DemoScanPack } from "@omnivigil/core";

export interface DemoPackSpec {
  pack: DemoScanPack;
  assetType: "contract" | "web_app";
  /** Basename stored in asset.config.sources. */
  fileName: string;
  /** Path under monorepo root. */
  corpusRel: string;
}

export const DEMO_PACK_SPECS: Record<DemoScanPack, DemoPackSpec> = {
  "solidity-reentrancy": {
    pack: "solidity-reentrancy",
    assetType: "contract",
    fileName: "classic-cei.sol",
    corpusRel: "packages/blockchain-engine/fixtures/corpus/reentrancy/classic-cei.sol",
  },
  "js-xss": {
    pack: "js-xss",
    assetType: "web_app",
    fileName: "xss-innerhtml.ts",
    corpusRel: "packages/traditional-engine/fixtures/corpus/js/xss-innerhtml.ts",
  },
};

/** Walk up from start until pnpm-workspace.yaml is found. */
export function findRepoRoot(start: string = __dirname): string {
  let dir = start;
  for (;;) {
    if (existsSync(join(dir, "pnpm-workspace.yaml"))) return dir;
    const parent = dirname(dir);
    if (parent === dir) {
      throw new Error("pnpm-workspace.yaml not found above demo-packs");
    }
    dir = parent;
  }
}

export function loadDemoPackSource(pack: DemoScanPack): { fileName: string; content: string; corpusAbs: string } {
  const spec = DEMO_PACK_SPECS[pack];
  const corpusAbs = join(findRepoRoot(), spec.corpusRel);
  if (!existsSync(corpusAbs)) {
    throw new Error(`demo corpus missing: ${spec.corpusRel}`);
  }
  return { fileName: spec.fileName, content: readFileSync(corpusAbs, "utf8"), corpusAbs };
}
