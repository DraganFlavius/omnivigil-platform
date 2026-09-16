import { createHash } from "node:crypto";

export interface OnChainSnapshot {
  address: string;
  chainId: number;
  bytecodeHash: string | null;
  detail: string;
}

/** Read-only watch. Never submits a transaction. */
export async function pollContract(opts: {
  chainId: number;
  address: string;
  rpcUrl?: string;
  fetchImpl?: typeof fetch;
}): Promise<OnChainSnapshot> {
  if (!opts.rpcUrl) {
    return { address: opts.address, chainId: opts.chainId, bytecodeHash: null, detail: "no-rpc" };
  }
  const fetchImpl = opts.fetchImpl ?? fetch;
  try {
    const response = await fetchImpl(opts.rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "eth_getCode",
        params: [opts.address, "latest"],
      }),
    });
    const json = (await response.json()) as { result?: string; error?: { message?: string } };
    if (!json.result) {
      return {
        address: opts.address,
        chainId: opts.chainId,
        bytecodeHash: null,
        detail: json.error?.message ?? "empty-code",
      };
    }
    const bytecodeHash = createHash("sha256").update(json.result).digest("hex");
    return { address: opts.address, chainId: opts.chainId, bytecodeHash, detail: "ok" };
  } catch (error) {
    return {
      address: opts.address,
      chainId: opts.chainId,
      bytecodeHash: null,
      detail: error instanceof Error ? error.message : String(error),
    };
  }
}

export function bytecodeChanged(previous: string | null, next: string | null): boolean {
  if (!previous || !next) return false;
  return previous !== next;
}
