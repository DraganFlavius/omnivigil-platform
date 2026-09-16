import type { RpcCall, RpcClient } from "../types.js";

interface JsonRpcResponse {
  result?: string;
  error?: { message?: string };
}

export function createHttpRpc(url: string, fetchImpl: typeof fetch = fetch): RpcClient {
  const call = async (method: string, params: unknown[]): Promise<string> => {
    const res = await fetchImpl(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: AbortSignal.timeout(12_000),
    });
    const json = (await res.json()) as JsonRpcResponse;
    if (json.error?.message) throw new Error(json.error.message);
    return typeof json.result === "string" ? json.result : "0x";
  };
  return {
    getCode: (address) => call("eth_getCode", [address, "latest"]),
    getBalance: async (address) => BigInt(await call("eth_getBalance", [address, "latest"])),
    call: (req: RpcCall) => call("eth_call", [{ to: req.to, data: req.data }, "latest"]),
    getStorageAt: (address, slot) => call("eth_getStorageAt", [address, slot, "latest"]),
    blockNumber: async () => Number.parseInt(await call("eth_blockNumber", []), 16),
  };
}

export const SELECTORS = {
  owner: "0x8da5cb5b",
  paused: "0x5c975abb",
  totalSupply: "0x18160ddd",
  decimals: "0x313ce567",
  getOwner: "0x893d20e8",
} as const;

function decodeAddress(data: string): string | null {
  const hex = data.startsWith("0x") ? data.slice(2) : data;
  if (hex.length < 64) return null;
  const addr = `0x${hex.slice(24, 64)}`;
  if (/^0x0+$/.test(addr)) return null;
  return addr;
}

function decodeBool(data: string): boolean | null {
  const hex = data.startsWith("0x") ? data.slice(2) : data;
  if (!hex) return null;
  return BigInt(`0x${hex}`) !== 0n;
}

function decodeUint(data: string): string | null {
  const hex = data.startsWith("0x") ? data.slice(2) : data;
  if (!hex) return null;
  try {
    return BigInt(`0x${hex}`).toString();
  } catch {
    return null;
  }
}

export async function probeOnChain(
  rpc: RpcClient,
  address: string,
): Promise<import("../types.js").OnChainSnapshot> {
  const snapshot: import("../types.js").OnChainSnapshot = {};
  try {
    snapshot.bytecode = await rpc.getCode(address);
  } catch {
    snapshot.bytecode = "0x";
  }
  const safeCall = async (data: string): Promise<string | null> => {
    try {
      const result = await rpc.call({ to: address, data });
      return result && result !== "0x" ? result : null;
    } catch {
      return null;
    }
  };
  const ownerRaw = (await safeCall(SELECTORS.owner)) ?? (await safeCall(SELECTORS.getOwner));
  snapshot.owner = ownerRaw ? decodeAddress(ownerRaw) : null;
  if (snapshot.owner) {
    try {
      const code = await rpc.getCode(snapshot.owner);
      snapshot.ownerIsContract = Boolean(code && code !== "0x");
    } catch {
      snapshot.ownerIsContract = false;
    }
  }
  const pausedRaw = await safeCall(SELECTORS.paused);
  snapshot.paused = pausedRaw ? decodeBool(pausedRaw) : null;
  const supply = await safeCall(SELECTORS.totalSupply);
  snapshot.totalSupply = supply ? decodeUint(supply) : null;
  try {
    snapshot.nativeBalanceWei = (await rpc.getBalance(address)).toString();
  } catch {
    snapshot.nativeBalanceWei = undefined;
  }
  const bytecode = snapshot.bytecode ?? "0x";
  snapshot.hasMint = bytecode.includes("40c10f19") || bytecode.toLowerCase().includes("40c10f19");
  snapshot.hasBlacklist =
    bytecode.includes("fe575a87") || /black.?list/i.test(bytecode) || bytecode.includes("f9f92be4");
  return snapshot;
}
