import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
  scrypt as scryptCb,
  timingSafeEqual,
} from "node:crypto";
import { promisify } from "node:util";
import { API_KEY_PREFIX, INGEST_KEY_PREFIX, INVITE_TOKEN_PREFIX } from "@omnivigil/core";

const scrypt = promisify(scryptCb);
const SCRYPT_KEYLEN = 64;

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  const derived = (await scrypt(password, salt, SCRYPT_KEYLEN)) as Buffer;
  return `scrypt:${salt.toString("base64")}:${derived.toString("base64")}`;
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const [scheme, saltB64, hashB64] = stored.split(":");
  if (scheme !== "scrypt" || !saltB64 || !hashB64) {
    return false;
  }
  const salt = Buffer.from(saltB64, "base64");
  const expected = Buffer.from(hashB64, "base64");
  const derived = (await scrypt(password, salt, expected.length)) as Buffer;
  if (derived.length !== expected.length) {
    return false;
  }
  return timingSafeEqual(derived, expected);
}

export function generateApiKey(): { raw: string; prefix: string } {
  const raw = `${API_KEY_PREFIX}${randomBytes(32).toString("base64url")}`;
  return { raw, prefix: raw.slice(0, 20) };
}

export function hashApiKey(raw: string, pepper: string): string {
  return createHmac("sha256", pepper).update(raw).digest("hex");
}

export function looksLikeApiKey(token: string): boolean {
  return token.startsWith(API_KEY_PREFIX);
}

/** AES-256-GCM envelope used for webhook shared secrets (needed to verify inbound HMAC). */
export function encryptSecret(plain: string, pepper: string): string {
  const key = createHash("sha256").update(pepper).digest();
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `enc:v1:${iv.toString("base64url")}:${tag.toString("base64url")}:${ciphertext.toString("base64url")}`;
}

export function decryptSecret(packed: string, pepper: string): string {
  const [scheme, version, ivB64, tagB64, dataB64] = packed.split(":");
  if (scheme !== "enc" || version !== "v1" || !ivB64 || !tagB64 || !dataB64) {
    throw new Error("invalid secret envelope");
  }
  const key = createHash("sha256").update(pepper).digest();
  const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(ivB64, "base64url"));
  decipher.setAuthTag(Buffer.from(tagB64, "base64url"));
  return Buffer.concat([decipher.update(Buffer.from(dataB64, "base64url")), decipher.final()]).toString("utf8");
}

export function generateWebhookSecret(): { raw: string; prefix: string } {
  const raw = `whsec_${randomBytes(24).toString("base64url")}`;
  return { raw, prefix: raw.slice(0, 12) };
}

export function generateIngestKey(): { raw: string; prefix: string } {
  const raw = `${INGEST_KEY_PREFIX}${randomBytes(32).toString("base64url")}`;
  return { raw, prefix: raw.slice(0, 16) };
}

export function generateInviteToken(): { raw: string; prefix: string } {
  const raw = `${INVITE_TOKEN_PREFIX}${randomBytes(32).toString("base64url")}`;
  return { raw, prefix: raw.slice(0, 16) };
}
