import { createHash, createHmac } from "node:crypto";
import { AppError } from "@omnivigil/core";
import type { SecretProvider, SecretRecord, SecretRef } from "./types.js";

/**
 * AWS Secrets Manager GetSecretValue via SigV4. Credentials are read from the
 * standard AWS environment at call time and never logged.
 */
export class AwsSecretsManagerProvider implements SecretProvider {
  readonly name = "aws" as const;

  constructor(
    private readonly region = process.env.OMNIVIGIL_SECRETS_AWS_REGION ?? process.env.AWS_REGION ?? "us-east-1",
    private readonly fetchImpl: typeof fetch = fetch,
  ) {}

  async get(ref: SecretRef): Promise<SecretRecord> {
    const accessKey = process.env.AWS_ACCESS_KEY_ID;
    const secretKey = process.env.AWS_SECRET_ACCESS_KEY;
    const session = process.env.AWS_SESSION_TOKEN;
    if (!accessKey || !secretKey) {
      throw new AppError("unauthorized", "AWS credentials are not configured");
    }
    const host = `secretsmanager.${this.region}.amazonaws.com`;
    const body = JSON.stringify({
      SecretId: ref.path,
      ...(ref.version ? { VersionId: ref.version } : {}),
    });
    const headers = signAws({
      method: "POST",
      host,
      region: this.region,
      service: "secretsmanager",
      amzTarget: "secretsmanager.GetSecretValue",
      body,
      accessKey,
      secretKey,
      sessionToken: session,
    });
    const response = await this.fetchImpl(`https://${host}`, {
      method: "POST",
      headers,
      body,
      signal: AbortSignal.timeout(8_000),
    });
    if (!response.ok) {
      throw new AppError("not_found", `AWS Secrets Manager returned ${response.status}`);
    }
    const payload = (await response.json()) as { SecretString?: string; VersionId?: string };
    if (!payload.SecretString) {
      throw new AppError("not_found", "AWS secret has no SecretString");
    }
    return { ref, value: payload.SecretString, version: payload.VersionId ?? ref.version ?? null };
  }
}

export function signAws(input: {
  method: string;
  host: string;
  region: string;
  service: string;
  amzTarget: string;
  body: string;
  accessKey: string;
  secretKey: string;
  sessionToken?: string;
  now?: Date;
}): Record<string, string> {
  const now = input.now ?? new Date();
  const amzDate = now.toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256(input.body);
  const canonicalHeaders = [
    `content-type:application/x-amz-json-1.1`,
    `host:${input.host}`,
    `x-amz-date:${amzDate}`,
    `x-amz-target:${input.amzTarget}`,
  ];
  const signedHeaders = "content-type;host;x-amz-date;x-amz-target";
  const canonical = [
    input.method,
    "/",
    "",
    `${canonicalHeaders.join("\n")}\n`,
    signedHeaders,
    payloadHash,
  ].join("\n");
  const credentialScope = `${dateStamp}/${input.region}/${input.service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, credentialScope, sha256(canonical)].join("\n");
  const signingKey = hmac(
    hmac(hmac(hmac(`AWS4${input.secretKey}`, dateStamp), input.region), input.service),
    "aws4_request",
  );
  const signature = createHmac("sha256", signingKey).update(stringToSign).digest("hex");
  const headers: Record<string, string> = {
    "content-type": "application/x-amz-json-1.1",
    host: input.host,
    "x-amz-date": amzDate,
    "x-amz-target": input.amzTarget,
    authorization: `AWS4-HMAC-SHA256 Credential=${input.accessKey}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
  if (input.sessionToken) headers["x-amz-security-token"] = input.sessionToken;
  return headers;
}

function sha256(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function hmac(key: string | Buffer, value: string): Buffer {
  return createHmac("sha256", key).update(value, "utf8").digest();
}
