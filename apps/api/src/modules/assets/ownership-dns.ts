import { Resolver } from "node:dns/promises";
import { randomBytes } from "node:crypto";
import { AppError } from "@omnivigil/core";

export const DNS_TXT_TIMEOUT_MS = 3_000;
export const DNS_TXT_PREFIX = "_omnivigil";

export type TxtResolver = (hostname: string) => Promise<string[][]>;

export function issueOwnershipToken(): string {
  return `ovn_${randomBytes(16).toString("hex")}`;
}

export function ownershipHostnameFromAsset(asset: { type: string; config: unknown }): string {
  if (asset.type !== "web_app" && asset.type !== "api") {
    throw new AppError("validation_error", "dns ownership requires a web_app or api asset");
  }
  const config = (asset.config ?? {}) as { baseUrl?: unknown };
  if (typeof config.baseUrl !== "string" || !config.baseUrl.trim()) {
    throw new AppError("validation_error", "asset has no baseUrl to prove");
  }
  let hostname: string;
  try {
    hostname = new URL(config.baseUrl).hostname.toLowerCase();
  } catch {
    throw new AppError("validation_error", "asset baseUrl is not a valid URL");
  }
  if (!hostname || hostname === "localhost" || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname)) {
    throw new AppError("validation_error", "asset hostname is not a DNS name");
  }
  return hostname;
}

export function ownershipTxtName(hostname: string): string {
  return `${DNS_TXT_PREFIX}.${hostname}`;
}

export function createDnsTxtResolver(timeoutMs = DNS_TXT_TIMEOUT_MS): TxtResolver {
  return async (hostname) => {
    const resolver = new Resolver();
    const lookup = resolver.resolveTxt(hostname);
    const timeout = new Promise<never>((_, reject) => {
      setTimeout(() => reject(new AppError("unprocessable", "dns lookup timed out")), timeoutMs);
    });
    return Promise.race([lookup, timeout]);
  };
}

export function txtRecordsMatchToken(records: string[][], token: string): boolean {
  return records.some((chunks) => chunks.join("") === token);
}

export async function verifyOwnershipTxt(opts: {
  hostname: string;
  token: string;
  resolveTxt: TxtResolver;
}): Promise<boolean> {
  const name = ownershipTxtName(opts.hostname);
  const records = await opts.resolveTxt(name);
  return txtRecordsMatchToken(records, opts.token);
}
