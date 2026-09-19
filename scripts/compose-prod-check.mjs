/**
 * Validate production-shaped compose YAML role split (no docker required).
 *   node scripts/compose-prod-check.mjs
 *   ./scripts/compose-prod-check.sh
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
export const COMPOSE_FILE = join(root, "docker-compose.prod-sim.yml");
export const ENV_EXAMPLE = join(root, ".env.compose.example");

function fail(message) {
  throw new Error(message);
}

/** Extract a top-level service block by name (naive YAML slice). */
export function serviceBlock(yaml, name) {
  const re = new RegExp(`^  ${name}:\\r?\\n`, "m");
  const match = re.exec(yaml);
  if (!match) return null;
  const start = match.index + match[0].length;
  const rest = yaml.slice(start);
  const next = rest.search(/^  [a-zA-Z0-9_-]+:\s*$/m);
  return next === -1 ? rest : rest.slice(0, next);
}

/** api/worker must set user: with uid ≥ 1000 (not root). */
export function assertServiceNonRoot(block, name) {
  const m = block.match(/^\s*user:\s*["']?(\d+)(?::(\d+))?["']?\s*$/m);
  if (!m) fail(`${name} must set user: to a numeric non-root uid`);
  const uid = Number(m[1]);
  if (!Number.isFinite(uid) || uid < 1000) {
    fail(`${name} user uid must be ≥ 1000 (got ${m[1]})`);
  }
  return uid;
}

export function assertComposeProdShape(yaml) {
  for (const name of ["postgres", "migrate", "api", "worker", "web"]) {
    if (!serviceBlock(yaml, name)) fail(`missing service: ${name}`);
  }

  const migrate = serviceBlock(yaml, "migrate");
  if (!/DATABASE_URL:\s*\$\{MIGRATE_DATABASE_URL\}/.test(migrate)) {
    fail("migrate must set DATABASE_URL from ${MIGRATE_DATABASE_URL} (table owner)");
  }
  if (/DATABASE_URL:\s*\$\{DATABASE_URL\}/.test(migrate)) {
    fail("migrate must not use ${DATABASE_URL} (that is omnivigil_app)");
  }

  for (const name of ["api", "worker"]) {
    const block = serviceBlock(yaml, name);
    if (!/DATABASE_URL:\s*\$\{DATABASE_URL\}/.test(block)) {
      fail(`${name} must set DATABASE_URL from \${DATABASE_URL} (omnivigil_app)`);
    }
    if (/MIGRATE_DATABASE_URL/.test(block)) {
      fail(`${name} must not reference MIGRATE_DATABASE_URL`);
    }
    if (/OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS:\s*["']?true["']?/.test(block)) {
      fail(`${name} must not hard-code ALLOW_UNVERIFIED=true`);
    }
    if (/volumes:[\s\S]*?\.env(?:\.|$)/.test(block) || /:\s*\.\/\.env/.test(block)) {
      fail(`${name} must not bind-mount a host .env file`);
    }
    assertServiceNonRoot(block, name);
  }

  const web = serviceBlock(yaml, "web");
  if (!/OMNIVIGIL_INTERNAL_API_URL:/.test(web)) {
    fail("web must set OMNIVIGIL_INTERNAL_API_URL for BFF → api service DNS");
  }
  if (/OMNIVIGIL_INTERNAL_API_URL:.*localhost:8080/.test(web)) {
    fail("web OMNIVIGIL_INTERNAL_API_URL must not default to localhost:8080");
  }

  const postgres = serviceBlock(yaml, "postgres");
  if (!/init-app-role\.sh/.test(postgres)) {
    fail("postgres must mount scripts/compose/init-app-role.sh into docker-entrypoint-initdb.d");
  }
  if (!/image:\s*postgres:16/.test(postgres)) {
    fail("postgres must be image postgres:16 (alpine ok)");
  }

  return { ok: true };
}

export function assertEnvExampleRoles(envText) {
  const migrateLine = envText.match(/^MIGRATE_DATABASE_URL=(.+)$/m)?.[1] ?? "";
  const appLine = envText.match(/^DATABASE_URL=(.+)$/m)?.[1] ?? "";
  if (!/postgresql:\/\/omnivigil:/.test(migrateLine)) {
    fail(".env.compose.example MIGRATE_DATABASE_URL must use user omnivigil (owner)");
  }
  if (!/postgresql:\/\/omnivigil_app:/.test(appLine)) {
    fail(".env.compose.example DATABASE_URL must use user omnivigil_app");
  }
  if (!/^NODE_ENV=production$/m.test(envText)) {
    fail(".env.compose.example must set NODE_ENV=production");
  }
  if (/^OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS=true$/m.test(envText)) {
    fail(".env.compose.example must not enable ALLOW_UNVERIFIED");
  }
  return { ok: true };
}

export function runComposeProdCheck() {
  const yaml = readFileSync(COMPOSE_FILE, "utf8");
  const envExample = readFileSync(ENV_EXAMPLE, "utf8");
  assertComposeProdShape(yaml);
  assertEnvExampleRoles(envExample);
  return { ok: true, compose: COMPOSE_FILE, envExample: ENV_EXAMPLE };
}

const invoked =
  typeof process.argv[1] === "string" &&
  /compose-prod-check\.mjs$/.test(process.argv[1].replace(/\\/g, "/"));
if (invoked) {
  try {
    const result = runComposeProdCheck();
    console.log(JSON.stringify(result, null, 2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : error);
    process.exit(1);
  }
}
