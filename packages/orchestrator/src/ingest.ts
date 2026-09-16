import { AppError, type Asset, type ScanEngine } from "@omnivigil/core";

const TRADITIONAL = new Set(["web_app", "api", "repository", "infrastructure"]);

export function ingest(engine: ScanEngine, assets: Asset[], assetId?: string | null): { blockchain: Asset[]; traditional: Asset[] } {
  const scoped = assetId ? assets.filter((a) => a.id === assetId) : assets;
  if (scoped.length === 0) {
    throw new AppError("validation_error", "orchestrator ingest found no in-scope assets");
  }
  const blockchain = scoped.filter((a) => a.type === "contract");
  const traditional = scoped.filter((a) => TRADITIONAL.has(a.type));
  if (engine === "blockchain" && blockchain.length === 0) {
    throw new AppError("validation_error", "blockchain scans require a contract asset in scope");
  }
  if (engine === "traditional" && traditional.length === 0) {
    throw new AppError("validation_error", "traditional scans require a web, API, repository, or infrastructure asset");
  }
  if (engine === "orchestrated" && blockchain.length === 0 && traditional.length === 0) {
    throw new AppError("validation_error", "orchestrated scans require at least one supported asset");
  }
  if (engine === "blockchain") return { blockchain, traditional: [] };
  if (engine === "traditional") return { blockchain: [], traditional };
  return { blockchain, traditional };
}
