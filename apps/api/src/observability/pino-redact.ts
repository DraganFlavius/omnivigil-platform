/**
 * Shared pino / pino-http redaction for API + worker (Prompt 50).
 * Censor is "***". Sensitive auth/ingest/destination bodies are omitted entirely.
 */
import { stdSerializers } from "pino-http";

export const PINO_REDACT_CENSOR = "***";

/** Field / header paths that must never appear in application logs. */
export const PINO_REDACT_PATHS = [
  "password",
  "ownerPassword",
  "token",
  "inviteToken",
  "accessToken",
  "authorization",
  "cookie",
  "csrfToken",
  "secret",
  "rawSecret",
  "OMNIVIGIL_JWT_SECRET",
  "DATABASE_URL",
  "*.password",
  "*.ownerPassword",
  "*.token",
  "*.inviteToken",
  "*.accessToken",
  "*.authorization",
  "*.cookie",
  "*.csrfToken",
  "*.secret",
  "*.rawSecret",
  "*.OMNIVIGIL_JWT_SECRET",
  "*.DATABASE_URL",
  "req.headers.authorization",
  "req.headers.cookie",
  'req.headers["authorization"]',
  'req.headers["cookie"]',
  'req.headers["x-api-key"]',
  'req.headers["x-omnivigil-ingest-key"]',
  'req.headers["x-omnivigil-signature"]',
  "req.body.password",
  "req.body.ownerPassword",
  "req.body.token",
  "req.body.inviteToken",
  "req.body.accessToken",
  "req.body.csrfToken",
  "req.body.secret",
  "req.body.rawSecret",
] as const;

/** Routes whose request bodies must not be logged (even redacted fields can leak shape). */
export const SENSITIVE_BODY_PATH_SUFFIXES = [
  "/v1/auth/login",
  "/v1/auth/invite/accept",
  "/v1/ingest/findings",
  "/v1/destinations",
  "/v1/ingest-keys",
] as const;

export function requestPathFromUrl(url: string | undefined): string {
  if (!url) return "";
  const path = url.split("?")[0] ?? "";
  return path;
}

export function shouldOmitRequestBody(url: string | undefined): boolean {
  const path = requestPathFromUrl(url);
  return SENSITIVE_BODY_PATH_SUFFIXES.some(
    (suffix) => path === suffix || path.endsWith(suffix),
  );
}

export type LoggedRequest = {
  id?: string;
  method?: string;
  url?: string;
  headers?: Record<string, unknown>;
  body?: unknown;
  remoteAddress?: string;
  remotePort?: number;
};

/**
 * Serialize req for logs: drop bodies on sensitive routes; always keep headers
 * (authorization/cookie still hit PINO_REDACT_PATHS).
 */
export function serializeLoggedRequest(req: LoggedRequest): LoggedRequest {
  const url = req.url;
  const base: LoggedRequest = {
    id: req.id,
    method: req.method,
    url,
    headers: req.headers,
    remoteAddress: req.remoteAddress,
    remotePort: req.remotePort,
  };
  if (shouldOmitRequestBody(url)) {
    return { ...base, body: PINO_REDACT_CENSOR };
  }
  if (req.body !== undefined) {
    return { ...base, body: req.body };
  }
  return base;
}

export function pinoRedactOptions() {
  return {
    paths: [...PINO_REDACT_PATHS],
    censor: PINO_REDACT_CENSOR,
  };
}

export function pinoHttpSerializers() {
  return {
    req(req: LoggedRequest & { raw?: { body?: unknown; url?: string } }) {
      const standard = stdSerializers.req(req as never) as LoggedRequest;
      const url = standard.url ?? req.url ?? req.raw?.url;
      const body = req.body ?? req.raw?.body;
      return serializeLoggedRequest({
        ...standard,
        url,
        body,
        headers: (standard.headers ?? req.headers) as Record<string, unknown>,
      });
    },
  };
}

/** Nest LoggerModule / worker shared pinoHttp fragment (redact + serializers only). */
export function sharedPinoHttpRedaction() {
  return {
    redact: pinoRedactOptions(),
    serializers: pinoHttpSerializers(),
  };
}
