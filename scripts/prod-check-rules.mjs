/**
 * Production-shaped env checklist (Prompt 28).
 * Keep db-role / toy-secret lists in sync with apps/api/src/config/production-guard.ts.
 * Pure: no live secrets, no database, no HTTP.
 */

import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const PRODUCTION_DB_ROLE = "omnivigil_app";

export const FORBIDDEN_PRODUCTION_DB_USERS = ["postgres", "omnivigil", "root", "supabase_admin"];

export const TOY_SECRET_SUBSTRINGS = [
  "change-me",
  "ci-jwt-secret",
  "e2e-jwt-secret",
  "must-be-at-least",
  "password",
  "secret123",
];

export const EXAMPLE_SECRETS = new Set([
  "replace-with-a-long-random-secret",
  "replace-with-a-long-random-pepper",
  "replace-with-a-long-random-hmac-key",
]);

export const PROD_CHECK_IDS = [
  "db_role",
  "secrets",
  "unverified_assets",
  "oidc",
  "email_sink",
  "source_repo_allowlist",
  "cookie_secure",
  "engine_child",
  "sandbox_fallback",
];

export const ENGINE_CHILD_RELATIVE = "apps/api/dist/engine-child.js";

const JWT_KEYS = ["OMNIVIGIL_JWT_SECRET", "JWT_SECRET"];
const PEPPER_KEYS = ["OMNIVIGIL_API_KEY_PEPPER", "OMNIVIGIL_PEPPER", "PEPPER"];
const ENVELOPE_KEYS = [
  "DESTINATION_ENVELOPE_KEY",
  "OMNIVIGIL_DESTINATION_ENVELOPE_KEY",
  "OMNIVIGIL_EVIDENCE_HMAC_KEY",
];

const RULES_DIR = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_REPO_ROOT = join(RULES_DIR, "..");

function firstPresent(env, keys) {
  for (const key of keys) {
    const value = env[key];
    if (value !== undefined && value !== null && String(value).length > 0) return String(value);
  }
  return "";
}

function presentPairs(env, keys) {
  const out = [];
  for (const key of keys) {
    const value = env[key];
    if (value === undefined || value === null || value === "") continue;
    out.push({ key, value: String(value) });
  }
  return out;
}

export function isProductionToySecret(value) {
  if (typeof value !== "string" || !value) return true;
  if (EXAMPLE_SECRETS.has(value)) return true;
  const lower = value.toLowerCase();
  return TOY_SECRET_SUBSTRINGS.some((token) => lower.includes(token));
}

export function secretMeetsProductionBar(value) {
  return typeof value === "string" && value.length >= 32 && !isProductionToySecret(value);
}

export function parseEnvFile(text) {
  const env = {};
  if (typeof text !== "string" || !text) return env;
  for (const rawLine of text.split(/\r?\n/)) {
    let line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    if (line.startsWith("export ")) line = line.slice(7).trim();
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    if (!key) continue;
    let value = line.slice(eq + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"') && value.length >= 2) ||
      (value.startsWith("'") && value.endsWith("'") && value.length >= 2)
    ) {
      value = value.slice(1, -1);
    }
    env[key] = value;
  }
  return env;
}

export function loadEnvFile(filePath) {
  return parseEnvFile(readFileSync(filePath, "utf8"));
}

/** Same URL username extract as production-guard.databaseUserFromUrl (no throw). */
export function databaseUserFromUrl(databaseUrl) {
  const trimmed = typeof databaseUrl === "string" ? databaseUrl.trim() : "";
  if (!trimmed) return "";
  try {
    const normalized = trimmed.replace(/^postgres(?:ql)?:/i, "http:");
    const parsed = new URL(normalized);
    return decodeURIComponent(parsed.username ?? "").trim();
  } catch {
    return "";
  }
}

function result(id, status, detail) {
  return { id, status, detail };
}

export function checkDbRole(env) {
  const databaseUrl = firstPresent(env, ["DATABASE_URL"]);
  if (!databaseUrl) return result("db_role", "FAIL", "DATABASE_URL is missing");
  const user = databaseUserFromUrl(databaseUrl).toLowerCase();
  if (!user) return result("db_role", "FAIL", "DATABASE_URL user could not be parsed");
  if (FORBIDDEN_PRODUCTION_DB_USERS.includes(user)) {
    return result("db_role", "FAIL", `DATABASE_URL user '${user}' is forbidden in production`);
  }
  if (user !== PRODUCTION_DB_ROLE) {
    return result("db_role", "FAIL", `DATABASE_URL user must be ${PRODUCTION_DB_ROLE}`);
  }
  return result("db_role", "PASS", `DATABASE_URL user is ${PRODUCTION_DB_ROLE}`);
}

export function checkSecrets(env) {
  const jwt = firstPresent(env, JWT_KEYS);
  const pepper = firstPresent(env, PEPPER_KEYS);
  const envelopes = presentPairs(env, ENVELOPE_KEYS);
  if (!secretMeetsProductionBar(jwt)) {
    return result("secrets", "FAIL", "JWT secret missing, shorter than 32, or an example/toy value");
  }
  if (!secretMeetsProductionBar(pepper)) {
    return result("secrets", "FAIL", "pepper missing, shorter than 32, or an example/toy value");
  }
  if (envelopes.length === 0) {
    return result("secrets", "FAIL", "destination envelope key missing (DESTINATION_ENVELOPE_KEY or OMNIVIGIL_EVIDENCE_HMAC_KEY)");
  }
  for (const { key, value } of envelopes) {
    if (!secretMeetsProductionBar(value)) {
      return result("secrets", "FAIL", `${key} is shorter than 32 or an example/toy value`);
    }
  }
  return result("secrets", "PASS", "JWT, pepper, and destination envelope meet length and example bars");
}

function isEnabledFlag(value) {
  return value === true || value === "true";
}

export function checkUnverifiedAssets(env) {
  const raw = env.OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS;
  if (isEnabledFlag(raw)) {
    return result("unverified_assets", "FAIL", "OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS must not be true");
  }
  return result("unverified_assets", "PASS", "OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS is not true");
}

function isHttpsUrl(value) {
  if (typeof value !== "string" || !value.trim()) return false;
  try {
    const parsed = new URL(value.trim());
    return parsed.protocol === "https:" && Boolean(parsed.hostname);
  } catch {
    return false;
  }
}

export function checkOidc(env) {
  const issuer = firstPresent(env, ["OMNIVIGIL_OIDC_ISSUER"]).trim();
  if (!issuer) {
    return result("oidc", "WARN", "OIDC issuer unset (allowed)");
  }
  const redirect = firstPresent(env, ["OMNIVIGIL_OIDC_REDIRECT_URI"]);
  if (!isHttpsUrl(redirect)) {
    return result("oidc", "FAIL", "OIDC issuer is set but OMNIVIGIL_OIDC_REDIRECT_URI must be https");
  }
  return result("oidc", "PASS", "OIDC redirect URI is https");
}

/** Email digests fall back to the log sink when neither transport is configured. */
export function checkEmailSink(env) {
  const nodeEnv = firstPresent(env, ["NODE_ENV"]);
  const smtp = firstPresent(env, ["OMNIVIGIL_SMTP_URL"]).trim();
  const webhook = firstPresent(env, ["OMNIVIGIL_MAIL_WEBHOOK"]).trim();
  if (smtp || webhook) {
    return result("email_sink", "PASS", "email transport configured");
  }
  if (nodeEnv === "production") {
    return result(
      "email_sink",
      "WARN",
      "OMNIVIGIL_SMTP_URL and OMNIVIGIL_MAIL_WEBHOOK unset; email destinations use log sink",
    );
  }
  return result("email_sink", "PASS", "non-production may use log sink");
}

function isRawIpHost(host) {
  const h = host.replace(/^\[|\]$/g, "");
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(h)) return true;
  if (h.includes(":")) return true;
  return false;
}

function allowlistHosts(raw) {
  if (typeof raw !== "string" || !raw.trim()) return [];
  const parts = raw.split(/[,;\n]/).map((p) => p.trim()).filter(Boolean);
  const hosts = [];
  for (const part of parts) {
    let host = "";
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(part)) {
      try {
        host = new URL(part).hostname;
      } catch {
        hosts.push({ host: "", raw: part, invalid: true });
        continue;
      }
    } else {
      const withoutGit = part.replace(/\.git$/i, "").replace(/\/+$/, "");
      host = withoutGit.split("/")[0] ?? "";
      if (host.includes("@")) {
        hosts.push({ host, raw: part, invalid: true });
        continue;
      }
      if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(host)) {
        host = host.split(":")[0] ?? host;
      }
    }
    host = host.toLowerCase().replace(/^www\./, "");
    hosts.push({ host, raw: part, invalid: !host });
  }
  return hosts;
}

export function checkSourceRepoAllowlist(env) {
  const raw = firstPresent(env, ["OMNIVIGIL_SOURCE_REPO_ALLOWLIST", "SOURCE_REPO_ALLOWLIST"]);
  if (!raw.trim()) {
    return result("source_repo_allowlist", "PASS", "OMNIVIGIL_SOURCE_REPO_ALLOWLIST unset");
  }
  const entries = allowlistHosts(raw);
  if (entries.length === 0) {
    return result("source_repo_allowlist", "FAIL", "source repo allowlist could not be parsed");
  }
  for (const entry of entries) {
    if (entry.invalid || !entry.host) {
      return result("source_repo_allowlist", "FAIL", "source repo allowlist entry is not a github.com host");
    }
    if (isRawIpHost(entry.host)) {
      return result("source_repo_allowlist", "FAIL", "source repo allowlist must not use raw IP hosts");
    }
    if (entry.host !== "github.com") {
      return result("source_repo_allowlist", "FAIL", "source repo allowlist hosts must be github.com only");
    }
  }
  return result("source_repo_allowlist", "PASS", "source repo allowlist is github.com only");
}

export function checkCookieSecure(env) {
  const nodeEnv = firstPresent(env, ["NODE_ENV"]);
  if (nodeEnv !== "production") {
    return result("cookie_secure", "FAIL", "NODE_ENV must be production (Secure cookies)");
  }
  return result("cookie_secure", "PASS", "NODE_ENV=production implies cookie Secure");
}

export function engineChildPath(repoRoot = DEFAULT_REPO_ROOT) {
  return join(repoRoot, ENGINE_CHILD_RELATIVE);
}

export function checkEngineChild(options = {}) {
  const requireExists = options.requireEngineChild === true;
  const exists =
    typeof options.engineChildExists === "boolean"
      ? options.engineChildExists
      : existsSync(engineChildPath(options.repoRoot ?? DEFAULT_REPO_ROOT));
  if (exists) {
    return result("engine_child", "PASS", `${ENGINE_CHILD_RELATIVE} exists`);
  }
  if (requireExists) {
    return result("engine_child", "FAIL", `${ENGINE_CHILD_RELATIVE} missing after build`);
  }
  return result("engine_child", "WARN", `${ENGINE_CHILD_RELATIVE} missing (dry-run; not built)`);
}

/** Production + OMNIVIGIL_SANDBOX_FALLBACK=host is an explicit WARN (dev-only escape hatch). */
export function checkSandboxFallback(env) {
  const nodeEnv = firstPresent(env, ["NODE_ENV"]);
  const fallback = firstPresent(env, ["OMNIVIGIL_SANDBOX_FALLBACK"]).trim();
  if (nodeEnv === "production" && fallback === "host") {
    return result(
      "sandbox_fallback",
      "WARN",
      "OMNIVIGIL_SANDBOX_FALLBACK=host in production (dev escape hatch; not silent)",
    );
  }
  return result("sandbox_fallback", "PASS", "no production host fallback for runsc");
}

export function evaluateProdChecks(env, options = {}) {
  const checks = [
    checkDbRole(env),
    checkSecrets(env),
    checkUnverifiedAssets(env),
    checkOidc(env),
    checkEmailSink(env),
    checkSourceRepoAllowlist(env),
    checkCookieSecure(env),
    checkEngineChild(options),
    checkSandboxFallback(env),
  ];
  const failed = checks.some((c) => c.status === "FAIL");
  return { ok: !failed, checks };
}

export function formatChecklistMarkdown(evaluation) {
  const lines = [
    "# Production env checklist",
    "",
    "| Check | Status | Detail |",
    "|-------|--------|--------|",
    ...evaluation.checks.map((c) => `| ${c.id} | ${c.status} | ${c.detail} |`),
    "",
    evaluation.ok ? "**Result: PASS**" : "**Result: FAIL**",
  ];
  return lines.join("\n");
}

export function shouldRequireEngineChild(processEnv = process.env, argv = []) {
  if (argv.includes("--allow-missing-engine-child")) return false;
  if (argv.includes("--require-engine-child")) return true;
  if (processEnv.PROD_CHECK_REQUIRE_ENGINE_CHILD === "true") return true;
  if (processEnv.CI === "true") return true;
  return false;
}
