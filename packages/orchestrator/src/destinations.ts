import { createHmac, timingSafeEqual } from "node:crypto";
import { lookup as dnsLookup } from "node:dns/promises";
import { assertOwnerWebhookUrl, isPrivateOrLocalHostname, type DestinationEvent, type FindingLocation } from "@omnivigil/core";

export const DESTINATION_WEBHOOK_SPEC = "1.0" as const;
export const DESTINATION_TIMEOUT_MS = 5_000;

export interface WebhookFinding {
  fingerprint: string;
  detectorId: string;
  severity: string;
  confidence: number;
  location?: FindingLocation;
}

export interface DestinationWebhookPayload {
  specVersion: "1.0";
  event: DestinationEvent;
  tenantId: string;
  projectId: string;
  scanId: string;
  findings: WebhookFinding[];
  sarifDownload: string;
}

export function signDestinationBody(secret: string, rawBody: string): string {
  return createHmac("sha256", secret).update(rawBody).digest("hex");
}

export function verifyDestinationSignature(secret: string, rawBody: string, signature: string): boolean {
  const given = signature.replace(/^sha256=/i, "").trim();
  const digest = signDestinationBody(secret, rawBody);
  const a = Buffer.from(given, "hex");
  const b = Buffer.from(digest, "hex");
  if (a.length !== b.length || a.length === 0) return false;
  return timingSafeEqual(a, b);
}

export function redactWebhookFinding(input: {
  fingerprint: string;
  detectorId: string;
  severity: string;
  confidence: number;
  location: FindingLocation;
}): WebhookFinding {
  const finding: WebhookFinding = {
    fingerprint: input.fingerprint,
    detectorId: input.detectorId,
    severity: input.severity,
    confidence: input.confidence,
  };
  if (input.detectorId === "secrets-hardcoded") {
    return finding;
  }
  finding.location = input.location;
  return finding;
}

export function planDestinationEvents(opts: {
  newFindings: WebhookFinding[];
  regressedFindings: WebhookFinding[];
}): Array<{ event: DestinationEvent; findings: WebhookFinding[] }> {
  const planned: Array<{ event: DestinationEvent; findings: WebhookFinding[] }> = [
    { event: "scan.completed", findings: opts.newFindings },
  ];
  if (opts.regressedFindings.length > 0) {
    planned.push({ event: "finding.regressed", findings: opts.regressedFindings });
  }
  return planned;
}

export function buildDestinationPayload(opts: {
  event: DestinationEvent;
  tenantId: string;
  projectId: string;
  scanId: string;
  findings: WebhookFinding[];
  sarifReportId: string;
}): DestinationWebhookPayload {
  return {
    specVersion: DESTINATION_WEBHOOK_SPEC,
    event: opts.event,
    tenantId: opts.tenantId,
    projectId: opts.projectId,
    scanId: opts.scanId,
    findings: opts.findings,
    sarifDownload: `/v1/reports/${opts.sarifReportId}/download`,
  };
}

export async function assertWebhookDispatchTarget(
  url: string,
  lookup: (hostname: string) => Promise<string[]> = resolvePublicAddresses,
): Promise<void> {
  const parsed = new URL(assertOwnerWebhookUrl(url));
  const host = parsed.hostname;
  if (isPrivateOrLocalHostname(host)) {
    throw new Error("url host is not a public address");
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) {
    return;
  }
  const addresses = await lookup(host);
  for (const address of addresses) {
    if (isPrivateOrLocalHostname(address)) {
      throw new Error("url host resolved to a private address");
    }
  }
}

async function resolvePublicAddresses(hostname: string): Promise<string[]> {
  const records = await dnsLookup(hostname, { all: true });
  return records.map((row) => row.address);
}

export async function deliverDestinationWebhook(
  opts: {
    url: string;
    secret: string;
    payload: DestinationWebhookPayload;
    timestampSec?: number;
  },
  fetchImpl: typeof fetch = fetch,
  lookup?: (hostname: string) => Promise<string[]>,
): Promise<{ delivered: boolean; errorMessage: string | null; status: number | null; attempts: number }> {
  try {
    await assertWebhookDispatchTarget(opts.url, lookup ?? resolvePublicAddresses);
  } catch (error) {
    return {
      delivered: false,
      errorMessage: error instanceof Error ? error.message : String(error),
      status: null,
      attempts: 0,
    };
  }
  const rawBody = JSON.stringify(opts.payload);
  const timestamp = String(opts.timestampSec ?? Math.floor(Date.now() / 1000));
  const signature = signDestinationBody(opts.secret, rawBody);
  const headers = {
    "content-type": "application/json",
    "x-omnivigil-signature": signature,
    "x-omnivigil-timestamp": timestamp,
  };
  let attempts = 0;
  let lastStatus: number | null = null;
  let lastError: string | null = null;
  for (let tryIndex = 0; tryIndex < 2; tryIndex += 1) {
    attempts += 1;
    const result = await postOnce(opts.url, rawBody, headers, fetchImpl);
    lastStatus = result.status;
    lastError = result.errorMessage;
    if (result.delivered) {
      return { delivered: true, errorMessage: null, status: result.status, attempts };
    }
    if (!result.retryable) {
      return { delivered: false, errorMessage: result.errorMessage, status: result.status, attempts };
    }
  }
  return { delivered: false, errorMessage: lastError, status: lastStatus, attempts };
}

async function postOnce(
  url: string,
  rawBody: string,
  headers: Record<string, string>,
  fetchImpl: typeof fetch,
): Promise<{ delivered: boolean; retryable: boolean; status: number | null; errorMessage: string | null }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), DESTINATION_TIMEOUT_MS);
  try {
    const response = await fetchImpl(url, {
      method: "POST",
      headers,
      body: rawBody,
      signal: controller.signal,
      redirect: "manual",
    });
    if (response.ok) {
      return { delivered: true, retryable: false, status: response.status, errorMessage: null };
    }
    const retryable = response.status >= 500;
    return {
      delivered: false,
      retryable,
      status: response.status,
      errorMessage: `http ${response.status}`,
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return { delivered: false, retryable: true, status: null, errorMessage: message };
  } finally {
    clearTimeout(timer);
  }
}
