import type { SecretProviderName } from "@omnivigil/core";

export interface SecretRef {
  provider: SecretProviderName;
  /** Vault: mount/path#key. AWS: secret-id or name. Env: variable name. */
  path: string;
  version?: string;
}

export interface SecretRecord {
  ref: SecretRef;
  value: string;
  version: string | null;
}

export interface SecretProvider {
  readonly name: SecretProviderName;
  get(ref: SecretRef): Promise<SecretRecord>;
}

export function parseSecretRef(raw: string, fallback: SecretProviderName): SecretRef {
  if (raw.startsWith("vault:")) return { provider: "vault", path: raw.slice("vault:".length) };
  if (raw.startsWith("aws:")) return { provider: "aws", path: raw.slice("aws:".length) };
  if (raw.startsWith("env:")) return { provider: "env", path: raw.slice("env:".length) };
  return { provider: fallback, path: raw };
}

export function redact(value: string): string {
  if (value.length <= 4) return "[redacted]";
  return `${value.slice(0, 2)}…[redacted]`;
}
