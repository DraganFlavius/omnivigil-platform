import { Logger } from "@nestjs/common";
import { redact, SecretResolver } from "@omnivigil/secrets";

/**
 * Resolves JWT and API-key pepper from Vault / AWS Secrets Manager when
 * `*_REF` variables are set. Direct env values remain for local/dev.
 */
export async function hydrateSecretsFromManager(): Promise<void> {
  const resolver = SecretResolver.fromEnv();
  const jwtRef = process.env.OMNIVIGIL_JWT_SECRET_REF;
  const pepperRef = process.env.OMNIVIGIL_API_KEY_PEPPER_REF;
  const evidenceRef = process.env.OMNIVIGIL_EVIDENCE_HMAC_KEY_REF;
  if (jwtRef) {
    const secret = await resolver.resolve(jwtRef);
    process.env.OMNIVIGIL_JWT_SECRET = secret.value;
    Logger.log(`JWT secret loaded from ${secret.ref.provider}:${redact(secret.ref.path)}`, "Secrets");
  }
  if (pepperRef) {
    const secret = await resolver.resolve(pepperRef);
    process.env.OMNIVIGIL_API_KEY_PEPPER = secret.value;
    Logger.log(`API key pepper loaded from ${secret.ref.provider}:${redact(secret.ref.path)}`, "Secrets");
  }
  if (evidenceRef) {
    const secret = await resolver.resolve(evidenceRef);
    process.env.OMNIVIGIL_EVIDENCE_HMAC_KEY = secret.value;
    Logger.log(`Evidence HMAC key loaded from ${secret.ref.provider}:${redact(secret.ref.path)}`, "Secrets");
  }
}
