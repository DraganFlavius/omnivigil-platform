import { AppError } from "@omnivigil/core";
import type { SecretProvider, SecretRecord, SecretRef } from "./types.js";

export class EnvSecretProvider implements SecretProvider {
  readonly name = "env" as const;

  async get(ref: SecretRef): Promise<SecretRecord> {
    const value = process.env[ref.path];
    if (!value) {
      throw new AppError("not_found", `environment secret ${ref.path} is not set`);
    }
    return { ref, value, version: null };
  }
}
