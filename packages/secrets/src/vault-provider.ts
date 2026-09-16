import { AppError } from "@omnivigil/core";
import type { SecretProvider, SecretRecord, SecretRef } from "./types.js";

interface VaultKvResponse {
  data?: { data?: Record<string, string>; metadata?: { version?: number } };
  errors?: string[];
}

/**
 * HashiCorp Vault KV v2. Token is read from VAULT_TOKEN / OMNIVIGIL_VAULT_TOKEN
 * at request time and is never written to logs.
 */
export class VaultSecretProvider implements SecretProvider {
  readonly name = "vault" as const;

  constructor(
    private readonly addr = process.env.OMNIVIGIL_VAULT_ADDR ?? process.env.VAULT_ADDR ?? "",
    private readonly fetchImpl: typeof fetch = fetch,
  ) {}

  async get(ref: SecretRef): Promise<SecretRecord> {
    if (!this.addr) {
      throw new AppError("internal", "Vault address is not configured");
    }
    const token = process.env.OMNIVIGIL_VAULT_TOKEN ?? process.env.VAULT_TOKEN;
    if (!token) {
      throw new AppError("unauthorized", "Vault token is not configured");
    }
    const [pathPart, key] = splitPathKey(ref.path);
    const url = `${trimSlash(this.addr)}/v1/${pathPart}`;
    const response = await this.fetchImpl(url, {
      headers: { "X-Vault-Token": token, "X-Vault-Request": "true" },
      signal: AbortSignal.timeout(8_000),
    });
    if (!response.ok) {
      throw new AppError("not_found", `Vault secret ${pathPart} returned ${response.status}`);
    }
    const body = (await response.json()) as VaultKvResponse;
    if (body.errors?.length) {
      throw new AppError("internal", "Vault rejected the secret request");
    }
    const data = body.data?.data ?? {};
    const value = key ? data[key] : data.value ?? data[Object.keys(data)[0] ?? ""];
    if (!value) {
      throw new AppError("not_found", "Vault secret has no usable value");
    }
    return {
      ref,
      value,
      version: body.data?.metadata?.version ? String(body.data.metadata.version) : ref.version ?? null,
    };
  }
}

function trimSlash(url: string): string {
  return url.endsWith("/") ? url.slice(0, -1) : url;
}

function splitPathKey(path: string): [string, string | undefined] {
  const [raw, key] = path.split("#");
  const trimmed = (raw ?? path).replace(/^secret\//, "secret/data/");
  const withData = trimmed.includes("/data/") ? trimmed : `secret/data/${trimmed}`;
  return [withData, key];
}
