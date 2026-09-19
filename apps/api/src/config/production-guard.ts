import { AppError, isAppError } from "@omnivigil/core";
import type { Env } from "./env";

export const PRODUCTION_DB_ROLE = "omnivigil_app";

export const FORBIDDEN_PRODUCTION_DB_USERS = ["postgres", "omnivigil", "root", "supabase_admin"] as const;

export const TOY_SECRET_SUBSTRINGS = [
  "change-me",
  "ci-jwt-secret",
  "e2e-jwt-secret",
  "must-be-at-least",
  "password",
  "secret123",
] as const;

/** Exact values from `.env.example` — never usable in production. */
export const EXAMPLE_SECRETS = new Set([
  "replace-with-a-long-random-secret",
  "replace-with-a-long-random-pepper",
  "replace-with-a-long-random-hmac-key",
]);

export const PRODUCTION_ROLE_PROBE_SQL =
  "SELECT current_user, rolbypassrls, rolsuper FROM pg_roles WHERE rolname = current_user";

export type ProductionIdentityCheck = "jwt" | "pepper" | "db_role" | "unverified_assets";

export interface ProductionIdentityInput {
  nodeEnv?: string | null;
  databaseUrl?: string | null;
  jwtSecret?: string | null;
  apiKeyPepper?: string | null;
  extraSecrets?: Record<string, string | undefined | null>;
  requireAppRole?: string | boolean | null;
  allowUnverifiedAssets?: string | boolean | null;
}

export interface RoleProbeRow {
  user: string;
  rolbypassrls: boolean;
  rolsuper: boolean;
}

function refused(check: ProductionIdentityCheck): never {
  if (process.env.NODE_ENV !== "test") {
    console.error(`production boot refused: ${check}`);
  }
  throw new AppError("forbidden", `production boot refused: ${check}`, { check }, true);
}

export function isProductionIdentityRequired(
  nodeEnv?: string | null,
  requireAppRole?: string | boolean | null,
): boolean {
  if (requireAppRole === true || requireAppRole === "true") return true;
  return nodeEnv === "production";
}

export function databaseUserFromUrl(databaseUrl: string): string {
  const trimmed = databaseUrl.trim();
  if (!trimmed) refused("db_role");
  try {
    const normalized = trimmed.replace(/^postgres(?:ql)?:/i, "http:");
    const parsed = new URL(normalized);
    const user = decodeURIComponent(parsed.username ?? "").trim();
    if (!user) refused("db_role");
    return user;
  } catch (error) {
    if (isAppError(error)) throw error;
    refused("db_role");
  }
}

export function isProductionToySecret(value: string): boolean {
  if (EXAMPLE_SECRETS.has(value)) return true;
  const lower = value.toLowerCase();
  return TOY_SECRET_SUBSTRINGS.some((token) => lower.includes(token));
}

function secretIsToy(value: string): boolean {
  return isProductionToySecret(value);
}

function assertSecret(value: string | null | undefined, check: "jwt" | "pepper"): void {
  if (!value || value.length < 32 || secretIsToy(value)) {
    refused(check);
  }
}

/**
 * Fail closed when a serving process would bypass FORCE RLS or boot with example secrets.
 * Pure: no Postgres. Live rolsuper/rolbypassrls is `assertProductionRoleAttributes`.
 */
function isEnabledFlag(value: string | boolean | null | undefined): boolean {
  return value === true || value === "true";
}

export function assertProductionIdentity(input: ProductionIdentityInput): { ok: true } {
  if (input.nodeEnv === "production" && isEnabledFlag(input.allowUnverifiedAssets)) {
    refused("unverified_assets");
  }
  if (!isProductionIdentityRequired(input.nodeEnv, input.requireAppRole)) {
    return { ok: true };
  }
  if (!input.databaseUrl) refused("db_role");
  const user = databaseUserFromUrl(input.databaseUrl).toLowerCase();
  if ((FORBIDDEN_PRODUCTION_DB_USERS as readonly string[]).includes(user)) {
    refused("db_role");
  }
  if (user !== PRODUCTION_DB_ROLE) refused("db_role");
  assertSecret(input.jwtSecret, "jwt");
  assertSecret(input.apiKeyPepper, "pepper");
  for (const extra of Object.values(input.extraSecrets ?? {})) {
    if (extra === undefined || extra === null || extra === "") continue;
    assertSecret(extra, "pepper");
  }
  return { ok: true };
}

export function assertProductionIdentityFromEnv(env: Env): { ok: true } {
  return assertProductionIdentity({
    nodeEnv: env.NODE_ENV,
    databaseUrl: env.DATABASE_URL,
    jwtSecret: env.OMNIVIGIL_JWT_SECRET,
    apiKeyPepper: env.OMNIVIGIL_API_KEY_PEPPER,
    extraSecrets: { evidence: env.OMNIVIGIL_EVIDENCE_HMAC_KEY },
    requireAppRole: env.OMNIVIGIL_REQUIRE_APP_ROLE,
    allowUnverifiedAssets: env.OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS,
  });
}

export function assertProductionRoleAttributes(row: RoleProbeRow): void {
  if (row.user.toLowerCase() !== PRODUCTION_DB_ROLE) refused("db_role");
  if (row.rolsuper || row.rolbypassrls) refused("db_role");
}

export function mapProductionRoleProbe(rows: Array<Record<string, unknown>> | null | undefined): RoleProbeRow | null {
  const row = rows?.[0];
  if (!row) return null;
  const user = String(row.current_user ?? row.user ?? "").trim();
  if (!user) return null;
  return {
    user,
    rolbypassrls: Boolean(row.rolbypassrls),
    rolsuper: Boolean(row.rolsuper),
  };
}

export async function assertProductionRoleLive(prisma: {
  $queryRawUnsafe: (query: string) => PromiseLike<unknown>;
}): Promise<void> {
  try {
    const rows = (await prisma.$queryRawUnsafe(PRODUCTION_ROLE_PROBE_SQL)) as Array<Record<string, unknown>>;
    const mapped = mapProductionRoleProbe(rows);
    if (!mapped) refused("db_role");
    assertProductionRoleAttributes(mapped);
  } catch (error) {
    if (isAppError(error)) throw error;
    refused("db_role");
  }
}

export async function assertProductionRoleLiveIfRequired(
  env: Pick<Env, "NODE_ENV" | "OMNIVIGIL_REQUIRE_APP_ROLE">,
  prisma: { $queryRawUnsafe: (query: string) => PromiseLike<unknown> },
): Promise<void> {
  if (!isProductionIdentityRequired(env.NODE_ENV, env.OMNIVIGIL_REQUIRE_APP_ROLE)) return;
  await assertProductionRoleLive(prisma);
}
