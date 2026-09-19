import { assertOwnerWebhookUrl } from "./input-guard.js";

/**
 * Tenant configs must not carry rpcUrl (SSRF). The control plane injects RPC
 * from OMNIVIGIL_RPC_ALLOWLIST: `1=https://rpc.example/eth,8453=https://rpc.example/base`.
 * HTTPS only; same private-host posture as owner webhooks.
 */
export function parseRpcAllowlist(raw: string | undefined): Map<number, string> {
  const out = new Map<number, string>();
  if (!raw?.trim()) return out;
  for (const part of raw.split(/[,;]/)) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf("=");
    if (eq <= 0) continue;
    const chainId = Number(trimmed.slice(0, eq));
    const url = trimmed.slice(eq + 1).trim();
    if (!Number.isInteger(chainId) || chainId <= 0 || !url) continue;
    assertOwnerWebhookUrl(url);
    out.set(chainId, url);
  }
  return out;
}

export function rpcUrlForChain(chainId: number, raw: string | undefined): string | undefined {
  return parseRpcAllowlist(raw).get(chainId);
}
