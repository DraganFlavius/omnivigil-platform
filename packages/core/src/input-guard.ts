import { AppError } from "./errors.js";

const MAX_URL_LENGTH = 2048;
const MAX_UPLOAD_BYTES = 5_000_000;
const MAX_FILENAME = 180;

const BLOCKED_SCHEMES = new Set(["file:", "javascript:", "data:", "vbscript:", "ftp:", "ws:", "wss:"]);

const GIT_HOSTS = new Set(["github.com", "www.github.com", "gitlab.com", "www.gitlab.com", "bitbucket.org", "www.bitbucket.org"]);

function allowPrivateUrls(): boolean {
  const env = process.env.NODE_ENV;
  if (process.env.OMNIVIGIL_ALLOW_PRIVATE_URLS === "true") return true;
  return env === "development" || env === "test";
}

function extraGitHosts(): string[] {
  return (process.env.OMNIVIGIL_GIT_HOST_ALLOWLIST ?? "")
    .split(",")
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
}

export function isIpv4(hostname: string): number[] | null {
  const m = hostname.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const parts = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (parts.some((n) => Number.isNaN(n) || n > 255)) return null;
  return parts;
}

export function isPrivateOrLocalHostname(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    host === "localhost" ||
    host === "localhost.localdomain" ||
    host === "::1" ||
    host === "0.0.0.0" ||
    host === "::" ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".localhost") ||
    host === "metadata" ||
    host === "metadata.internal" ||
    host === "metadata.google.internal" ||
    host === "metadata.aws.internal" ||
    host === "kubernetes.default.svc"
  ) {
    return true;
  }
  const v4 = isIpv4(host);
  if (v4) {
    const [a, b] = v4;
    if (a === 10 || a === 127 || a === 0 || a === 169 && b === 254) return true;
    if (a === 192 && b === 168) return true;
    if (a === 172 && b !== undefined && b >= 16 && b <= 31) return true;
    if (a === 100 && b !== undefined && b >= 64 && b <= 127) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
  }
  if (host.includes(":")) {
    if (host.startsWith("fc") || host.startsWith("fd") || host.startsWith("fe80")) return true;
  }
  return false;
}

export function parseHttpUrl(value: string, opts: { httpsOnly?: boolean } = {}): URL {
  if (typeof value !== "string" || value.length === 0 || value.length > MAX_URL_LENGTH) {
    throw new AppError("validation_error", "url is missing or too long");
  }
  if (/\s/.test(value) || value.includes("\\") || value.includes("@") && !value.includes("://")) {
    throw new AppError("validation_error", "url contains forbidden characters");
  }
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new AppError("validation_error", "url is not a valid absolute URL");
  }
  const protocol = parsed.protocol.toLowerCase();
  if (BLOCKED_SCHEMES.has(protocol)) {
    throw new AppError("validation_error", "url scheme is not allowed");
  }
  if (protocol !== "https:" && protocol !== "http:") {
    throw new AppError("validation_error", "url must be http or https");
  }
  if (opts.httpsOnly && protocol !== "https:") {
    throw new AppError("validation_error", "url must use https");
  }
  if (parsed.username || parsed.password) {
    throw new AppError("validation_error", "url must not embed credentials");
  }
  if (!parsed.hostname || parsed.hostname.length > 253) {
    throw new AppError("validation_error", "url host is invalid");
  }
  if (!allowPrivateUrls() && isPrivateOrLocalHostname(parsed.hostname)) {
    throw new AppError("validation_error", "url host is not a public address");
  }
  return parsed;
}

export function assertPublicHttpUrl(value: string): string {
  const httpsOnly = process.env.NODE_ENV === "production";
  return parseHttpUrl(value, { httpsOnly }).toString();
}

/**
 * Owner webhook destinations: HTTPS only, no private/link-local/metadata targets.
 * Unlike assertPublicHttpUrl, private hosts are never allowed (including test/dev).
 */
export function assertOwnerWebhookUrl(value: string): string {
  const parsed = parseHttpUrl(value, { httpsOnly: true });
  if (isPrivateOrLocalHostname(parsed.hostname)) {
    throw new AppError("validation_error", "url host is not a public address");
  }
  return parsed.toString();
}

export function assertRepositoryUrl(value: string): string {
  const httpsOnly = process.env.NODE_ENV === "production";
  const parsed = parseHttpUrl(value, { httpsOnly });
  const host = parsed.hostname.toLowerCase();
  const allowed = GIT_HOSTS.has(host) || extraGitHosts().includes(host);
  if (!allowed && !allowPrivateUrls()) {
    throw new AppError("validation_error", "repository host is not on the git allowlist");
  }
  return parsed.toString();
}

export function sanitizeRelativePath(filePath: string): string {
  const trimmed = filePath.replace(/\\/g, "/").trim();
  if (!trimmed || trimmed.length > 512) {
    throw new AppError("validation_error", "file path is invalid");
  }
  if (trimmed.startsWith("/") || trimmed.includes("://") || /^[a-zA-Z]:/.test(trimmed)) {
    throw new AppError("validation_error", "absolute file paths are not allowed");
  }
  const parts = trimmed.split("/");
  if (parts.some((p) => p === "" || p === "." || p === ".." || p === "~")) {
    throw new AppError("validation_error", "file path contains traversal segments");
  }
  return parts.join("/");
}

const SOURCE_NAME = /^[A-Za-z0-9._@()[\] +-]+$/;

export function sanitizeSourceMap(files: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [rawPath, content] of Object.entries(files)) {
    const path = sanitizeRelativePath(rawPath);
    const base = path.split("/").pop() ?? path;
    if (base.length > MAX_FILENAME || !SOURCE_NAME.test(base.replace(/\.[A-Za-z0-9]+$/, "x"))) {
      throw new AppError("validation_error", `illegal source file name: ${base}`);
    }
    if (typeof content !== "string") {
      throw new AppError("validation_error", "source file content must be text");
    }
    if (Buffer.byteLength(content, "utf8") > MAX_UPLOAD_BYTES) {
      throw new AppError("validation_error", `source file ${path} exceeds size limit`);
    }
    if (content.includes("\u0000")) {
      throw new AppError("validation_error", "source file contains a NUL byte");
    }
    out[path] = content;
  }
  return out;
}

export function sanitizeRawPayload(payload: unknown, maxBytes = 1_000_000): unknown {
  const raw = typeof payload === "string" ? payload : JSON.stringify(payload);
  if (Buffer.byteLength(raw, "utf8") > maxBytes) {
    throw new AppError("validation_error", "payload exceeds size limit");
  }
  if (raw.includes("\u0000")) {
    throw new AppError("validation_error", "payload contains a NUL byte");
  }
  return payload;
}
