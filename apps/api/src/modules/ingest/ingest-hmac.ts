import { createHash, createHmac, timingSafeEqual } from "node:crypto";

/** Canonical string: unix-seconds + "." + raw JSON body. */
export function ingestSignaturePayload(timestamp: string, rawBody: string): string {
  return `${timestamp}.${rawBody}`;
}

export function signIngestBody(secret: string, timestamp: string, rawBody: string): string {
  return createHmac("sha256", secret).update(ingestSignaturePayload(timestamp, rawBody)).digest("hex");
}

export function verifyIngestSignature(
  secret: string,
  timestamp: string,
  rawBody: string,
  signature: string,
): boolean {
  const given = signature.trim().toLowerCase();
  const digest = signIngestBody(secret, timestamp, rawBody);
  const a = Buffer.from(given, "hex");
  const b = Buffer.from(digest, "hex");
  if (a.length !== b.length || a.length === 0) return false;
  return timingSafeEqual(a, b);
}

export function sha256Hex(rawBody: string): string {
  return createHash("sha256").update(rawBody).digest("hex");
}

export const INGEST_SKEW_SECONDS = 300;
export const INGEST_MAX_BODY_BYTES = 512 * 1024;

export function assertIngestTimestamp(timestampHeader: string, nowSec = Math.floor(Date.now() / 1000)): number {
  if (!/^\d+$/.test(timestampHeader)) {
    throw new Error("skew");
  }
  const ts = Number(timestampHeader);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > INGEST_SKEW_SECONDS) {
    throw new Error("skew");
  }
  return ts;
}
