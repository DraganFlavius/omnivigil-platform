/**
 * Restore dump as table owner. Refuse omnivigil_app.
 * Entry: scripts/restore.sh → this file.
 */
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { databaseUserFromUrl } from "./prod-check-rules.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const APP_ROLE = "omnivigil_app";

export function resolveOwnerUrl(env = process.env) {
  return (env.MIGRATE_DATABASE_URL || env.OWNER_DATABASE_URL || "").trim();
}

export function assertOwnerRestoreUrl(url) {
  if (!url) {
    throw new Error("MIGRATE_DATABASE_URL (or OWNER_DATABASE_URL) is required");
  }
  const user = databaseUserFromUrl(url).toLowerCase();
  if (!user) {
    throw new Error("could not parse database user from URL");
  }
  if (user === APP_ROLE) {
    throw new Error("refuse: restore as table owner only (URL user must not be omnivigil_app)");
  }
  return user;
}

export function buildRestoreInvocation(url, dumpFile) {
  const abs = resolve(dumpFile);
  const gunzip = abs.endsWith(".gz")
    ? `gzip -dc "${abs}" | psql "${url}"`
    : `psql "${url}" -f "${abs}"`;
  return { shell: gunzip, dumpFile: abs };
}

export function planRestore(env = process.env, dumpFile) {
  if (!dumpFile) {
    throw new Error("usage: restore.sh [--dry-run] <dump.sql[.gz]>");
  }
  const url = resolveOwnerUrl(env);
  const user = assertOwnerRestoreUrl(url);
  const invocation = buildRestoreInvocation(url, dumpFile);
  return { url, user, invocation };
}

const AFTER =
  'run migrate if needed; serve as omnivigil_app';

function main(argv) {
  const dryRun = argv.includes("--dry-run");
  const positional = argv.filter((a) => a !== "--dry-run");
  const dumpFile = positional[0];
  try {
    const plan = planRestore(process.env, dumpFile);
    if (dryRun) {
      console.log(plan.invocation.shell);
      console.log(AFTER);
      process.exit(0);
    }
    if (!existsSync(plan.invocation.dumpFile)) {
      throw new Error(`dump not found: ${plan.invocation.dumpFile}`);
    }
    const result = spawnSync("sh", ["-c", plan.invocation.shell], {
      stdio: "inherit",
      env: process.env,
    });
    if (result.status !== 0) {
      process.exit(result.status ?? 1);
    }
    console.log(AFTER);
  } catch (error) {
    console.error(error instanceof Error ? error.message : error);
    process.exit(1);
  }
}

const invoked =
  typeof process.argv[1] === "string" && /restore\.mjs$/.test(process.argv[1].replace(/\\/g, "/"));
if (invoked) {
  main(process.argv.slice(2));
}
