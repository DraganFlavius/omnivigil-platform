/**
 * Postgres dump as table owner. Refuse omnivigil_app.
 * Entry: scripts/backup.sh → this file.
 */
import { spawnSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { databaseUserFromUrl } from "./prod-check-rules.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const APP_ROLE = "omnivigil_app";

export function resolveOwnerUrl(env = process.env) {
  return (env.MIGRATE_DATABASE_URL || env.OWNER_DATABASE_URL || "").trim();
}

export function assertOwnerDumpUrl(url) {
  if (!url) {
    throw new Error("MIGRATE_DATABASE_URL (or OWNER_DATABASE_URL) is required");
  }
  const user = databaseUserFromUrl(url).toLowerCase();
  if (!user) {
    throw new Error("could not parse database user from URL");
  }
  if (user === APP_ROLE) {
    throw new Error("refuse: dump as table owner only (URL user must not be omnivigil_app)");
  }
  return user;
}

export function backupStamp(date = new Date()) {
  const y = date.getUTCFullYear();
  const m = String(date.getUTCMonth() + 1).padStart(2, "0");
  const d = String(date.getUTCDate()).padStart(2, "0");
  const hh = String(date.getUTCHours()).padStart(2, "0");
  const mm = String(date.getUTCMinutes()).padStart(2, "0");
  return `${y}${m}${d}${hh}${mm}`;
}

export function backupOutPath(stamp, repoRoot = root) {
  return join(repoRoot, "artifacts", "backups", `omnivigil-${stamp}.sql.gz`);
}

/** Build argv for: pg_dump "$URL" | gzip > out */
export function buildPgDumpInvocation(url, outFile) {
  return {
    shell: `pg_dump --no-owner --no-acl "${url}" | gzip > "${outFile}"`,
    args: ["pg_dump", "--no-owner", "--no-acl", url],
    outFile,
  };
}

export function planBackup(env = process.env, opts = {}) {
  const url = resolveOwnerUrl(env);
  const user = assertOwnerDumpUrl(url);
  const stamp = opts.stamp ?? backupStamp(opts.now ?? new Date());
  const outFile = opts.outFile ?? backupOutPath(stamp, opts.repoRoot ?? root);
  const invocation = buildPgDumpInvocation(url, outFile);
  return { url, user, outFile, invocation };
}

function main(argv) {
  const dryRun = argv.includes("--dry-run");
  try {
    const plan = planBackup(process.env);
    const line = plan.invocation.shell;
    if (dryRun) {
      console.log(line);
      process.exit(0);
    }
    mkdirSync(dirname(plan.outFile), { recursive: true });
    const result = spawnSync("sh", ["-c", line], {
      stdio: "inherit",
      env: process.env,
    });
    if (result.status !== 0) {
      process.exit(result.status ?? 1);
    }
    console.log(`wrote ${plan.outFile}`);
  } catch (error) {
    console.error(error instanceof Error ? error.message : error);
    process.exit(1);
  }
}

const invoked =
  typeof process.argv[1] === "string" && /backup\.mjs$/.test(process.argv[1].replace(/\\/g, "/"));
if (invoked) {
  main(process.argv.slice(2));
}
