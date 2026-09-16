import { AppError, type SecretProviderName } from "@omnivigil/core";
import { AwsSecretsManagerProvider } from "./aws-provider.js";
import { EnvSecretProvider } from "./env-provider.js";
import type { SecretProvider, SecretRecord, SecretRef } from "./types.js";
import { parseSecretRef } from "./types.js";
import { VaultSecretProvider } from "./vault-provider.js";

export class SecretResolver {
  constructor(private readonly providers: Map<SecretProviderName, SecretProvider>) {}

  static fromEnv(): SecretResolver {
    const map = new Map<SecretProviderName, SecretProvider>([
      ["env", new EnvSecretProvider()],
      ["vault", new VaultSecretProvider()],
      ["aws", new AwsSecretsManagerProvider()],
    ]);
    return new SecretResolver(map);
  }

  async resolve(raw: string, fallback?: SecretProviderName): Promise<SecretRecord> {
    const providerName =
      fallback ??
      (process.env.OMNIVIGIL_SECRETS_PROVIDER as SecretProviderName | undefined) ??
      "env";
    const ref: SecretRef = parseSecretRef(raw, providerName);
    const provider = this.providers.get(ref.provider);
    if (!provider) {
      throw new AppError("internal", `secret provider ${ref.provider} is not registered`);
    }
    return provider.get(ref);
  }

  async resolveOrEnv(envName: string, refEnvName: string): Promise<string> {
    const ref = process.env[refEnvName];
    if (ref && ref.length > 0) {
      return (await this.resolve(ref)).value;
    }
    const direct = process.env[envName];
    if (!direct) {
      throw new AppError("internal", `${envName} is not set and ${refEnvName} is empty`);
    }
    return direct;
  }
}
