/**
 * Domain and API error codes. HTTP mapping lives in the API layer so core stays transport-agnostic.
 */
export const ERROR_CODES = [
  "validation_error",
  "unauthorized",
  "forbidden",
  "not_found",
  "conflict",
  "unprocessable",
  "tenant_mismatch",
  "tenant_disabled",
  "rate_limited",
  "auth_rate_limited",
  "scan_quota",
  "asset_quota",
  "payload_too_large",
  "member_other_tenant",
  "already_member",
  "session_revoked",
  "demo_disabled",
  "internal",
] as const;

export type ErrorCode = (typeof ERROR_CODES)[number];

export const ERROR_HTTP_STATUS: Record<ErrorCode, number> = {
  validation_error: 400,
  unauthorized: 401,
  forbidden: 403,
  not_found: 404,
  conflict: 409,
  unprocessable: 422,
  tenant_mismatch: 403,
  tenant_disabled: 403,
  rate_limited: 429,
  auth_rate_limited: 429,
  scan_quota: 429,
  asset_quota: 409,
  payload_too_large: 413,
  member_other_tenant: 409,
  already_member: 409,
  session_revoked: 401,
  demo_disabled: 403,
  internal: 500,
};

export class AppError extends Error {
  readonly code: ErrorCode;
  readonly details: unknown;
  readonly expose: boolean;

  constructor(code: ErrorCode, message: string, details?: unknown, expose = true) {
    super(message);
    this.name = "AppError";
    this.code = code;
    this.details = details ?? null;
    this.expose = expose;
  }

  get httpStatus(): number {
    return ERROR_HTTP_STATUS[this.code];
  }
}

export function isAppError(error: unknown): error is AppError {
  return error instanceof AppError;
}
