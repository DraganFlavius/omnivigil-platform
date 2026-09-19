#!/usr/bin/env node
/**
 * Fail-closed production env checklist. Reads a dry-run env file only — never live secrets.
 * Usage: node scripts/prod-check.mjs --env path/to/dummy.env
 *        PROD_CHECK_ENV=path/to/dummy.env node scripts/prod-check.mjs
 */

import { existsSync } from "node:fs";
import { resolve } from "node:path";
import {
  DEFAULT_REPO_ROOT,
  evaluateProdChecks,
  formatChecklistMarkdown,
  loadEnvFile,
  shouldRequireEngineChild,
} from "./prod-check-rules.mjs";

function parseArgs(argv) {
  let envPath = process.env.PROD_CHECK_ENV ?? "";
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      return { help: true, envPath: "", requireEngineChild: false };
    }
    if (arg === "--env" || arg === "-e") {
      envPath = argv[i + 1] ?? "";
      i += 1;
    } else if (arg.startsWith("--env=")) {
      envPath = arg.slice("--env=".length);
    }
  }
  return {
    help: false,
    envPath,
    requireEngineChild: shouldRequireEngineChild(process.env, argv),
  };
}

function usage() {
  return [
    "Usage: pnpm prod:check --env <dry-run.env>",
    "       PROD_CHECK_ENV=<dry-run.env> pnpm prod:check",
    "",
    "Reads only the given file. Do not point this at live production secrets.",
    "Flags: --require-engine-child   fail if apps/api/dist/engine-child.js is missing (CI after build)",
    "       --allow-missing-engine-child  warn instead (local dry-run before build)",
  ].join("\n");
}

const args = parseArgs(process.argv.slice(2));
if (args.help) {
  console.log(usage());
  process.exit(0);
}

if (!args.envPath) {
  console.error(usage());
  process.exit(1);
}

const resolved = resolve(args.envPath);
if (!existsSync(resolved)) {
  console.error(`prod-check: env file not found: ${resolved}`);
  process.exit(1);
}

const env = loadEnvFile(resolved);
const evaluation = evaluateProdChecks(env, {
  repoRoot: DEFAULT_REPO_ROOT,
  requireEngineChild: args.requireEngineChild,
});
console.log(formatChecklistMarkdown(evaluation));
process.exit(evaluation.ok ? 0 : 1);
