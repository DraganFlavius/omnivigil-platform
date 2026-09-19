import { createHash } from "node:crypto";
import { assertOwnerWebhookUrl, AppError } from "@omnivigil/core";

export interface OnChainSnapshot {
  address: string;
  chainId: number;
  bytecodeHash: string | null;
  detail: string;
}

export interface EthGetCodeResult {
  bytecode: string;
  bytecodeHash: string;
}

/** v1 read-only RPC: eth_getCode only. Never eth_sendRawTransaction / eth_sendTransaction. */
export const RPC_READ_METHODS = ["eth_getCode"] as const;
export const ETH_GET_CODE_TIMEOUT_MS = 5_000;

const SEND_METHODS = new Set(["eth_sendrawtransaction", "eth_sendtransaction"]);

export function assertReadOnlyRpcMethod(method: string): void {
  const normalized = method.trim().toLowerCase();
  if (SEND_METHODS.has(normalized)) {
    throw new AppError("forbidden", "RPC send methods are not allowed");
  }
  if (normalized !== "eth_getcode") {
    throw new AppError("forbidden", `RPC method '${method}' is not allowlisted for v1`);
  }
}

/**
 * Fetch contract bytecode from an operator-allowlisted HTTPS RPC.
 * SSRF: HTTPS only; rejects 127/8, 10/8, 169.254/16, metadata hosts (assertOwnerWebhookUrl).
 */
export async function ethGetCode(opts: {
  rpcUrl: string;
  address: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<EthGetCodeResult | null> {
  const rpcUrl = assertOwnerWebhookUrl(opts.rpcUrl);
  assertReadOnlyRpcMethod("eth_getCode");
  const fetchImpl = opts.fetchImpl ?? fetch;
  const timeoutMs = opts.timeoutMs ?? ETH_GET_CODE_TIMEOUT_MS;
  const response = await fetchImpl(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "eth_getCode",
      params: [opts.address, "latest"],
    }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const json = (await response.json()) as { result?: string; error?: { message?: string } };
  if (typeof json.result !== "string" || !json.result || json.result === "0x") {
    return null;
  }
  const bytecode = json.result;
  const bytecodeHash = createHash("sha256").update(bytecode).digest("hex");
  return { bytecode, bytecodeHash };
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
  try {
    const fetched = await ethGetCode({
      rpcUrl: opts.rpcUrl,
      address: opts.address,
      fetchImpl: opts.fetchImpl,
    });
    if (!fetched) {
      return {
        address: opts.address,
        chainId: opts.chainId,
        bytecodeHash: null,
        detail: "empty-code",
      };
    }
    return {
      address: opts.address,
      chainId: opts.chainId,
      bytecodeHash: fetched.bytecodeHash,
      detail: "ok",
    };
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
