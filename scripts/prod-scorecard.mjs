/**
 * Production-readiness scorecard. FAILS if any PASS row’s evidence is missing/broken.
 * Usage: node scripts/prod-scorecard.mjs
 * Fixture: SCORECARD_FIXTURE_MISSING=relative/path node scripts/prod-scorecard.mjs  → exit 1
 */
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

/** @typedef {{ id: string; status: "PASS" | "RESIDUAL"; label: string; evidence: string; check: (ctx: Ctx) => string | null }} Row */

/**
 * @typedef {{ root: string; read: (rel: string) => string | null; exists: (rel: string) => boolean }} Ctx
 */

export const PASS_ROWS = /** @type {const} */ ([
  "http_appmodule_no_engines",
  "prod_boot_rejects_owner_toy",
  "prod_rejects_allow_unverified",
  "findings_unique_tenant_fingerprint",
  "security_definer_search_path",
  "session_jti_revoked_logout",
  "ownership_required_scan",
  "corpus_gate_ge_26",
  "compose_migrate_vs_app_role",
  "backup_refuses_app_role",
  "self_scan_script",
  "ingest_replay_postgres",
  "api_worker_non_root",
  "engine_child_runsc_linux",
]);

export const RESIDUAL_ROWS = /** @type {const} */ ([
  "engine_child_host_non_linux",
  "email_sink_log_default",
  "oidc_jit_off_no_scim",
  "no_customer_managed_kms",
  "no_pentest_report",
  "ast_not_slither_semgrep",
  "hard_delete_not_implemented",
]);

function fixtureMissingRel() {
  return (process.env.SCORECARD_FIXTURE_MISSING ?? "").trim().replace(/\\/g, "/");
}

export function createCtx(repoRoot = root) {
  const missing = fixtureMissingRel();
  return {
    root: repoRoot,
    exists(rel) {
      const norm = rel.replace(/\\/g, "/");
      if (missing && (norm === missing || norm.endsWith("/" + missing) || missing.endsWith(norm))) {
        return false;
      }
      return existsSync(join(repoRoot, rel));
    },
    read(rel) {
      if (!this.exists(rel)) return null;
      return readFileSync(join(repoRoot, rel), "utf8");
    },
  };
}

function needFile(ctx, rel) {
  if (!ctx.exists(rel)) return `missing ${rel}`;
  return null;
}

function needIncludes(ctx, rel, needles, label) {
  const miss = needFile(ctx, rel);
  if (miss) return miss;
  const text = ctx.read(rel) ?? "";
  for (const n of needles) {
    if (!text.includes(n)) return `${rel} missing ${label ?? n}`;
  }
  return null;
}

function countCorpusPositives(ctx) {
  const files = [
    "packages/blockchain-engine/fixtures/corpus/expected.json",
    "packages/traditional-engine/fixtures/corpus/expected.json",
  ];
  let n = 0;
  for (const rel of files) {
    const raw = ctx.read(rel);
    if (!raw) return { n: 0, err: `missing ${rel}` };
    const parsed = JSON.parse(raw);
    for (const c of parsed.cases ?? []) {
      if (Array.isArray(c.expect) && c.expect.length > 0) n += 1;
    }
  }
  return { n, err: null };
}

/** @type {Row[]} */
export const ROWS = [
  {
    id: "http_appmodule_no_engines",
    status: "PASS",
    label: "HTTP AppModule has zero engine imports",
    evidence: "apps/api/src/app.module.ts",
    check(ctx) {
      const miss = needFile(ctx, this.evidence);
      if (miss) return miss;
      const text = ctx.read(this.evidence) ?? "";
      if (/@omnivigil\/(blockchain-engine|traditional-engine)/.test(text)) {
        return "app.module.ts imports an analysis engine";
      }
      return null;
    },
  },
  {
    id: "prod_boot_rejects_owner_toy",
    status: "PASS",
    label: "Production boot rejects DB owner + toy secrets",
    evidence: "apps/api/src/config/production-guard.ts",
    check(ctx) {
      return needIncludes(ctx, this.evidence, ["FORBIDDEN_PRODUCTION_DB_USERS", "TOY_SECRET_SUBSTRINGS", "assertProductionIdentity"]);
    },
  },
  {
    id: "prod_rejects_allow_unverified",
    status: "PASS",
    label: "Production rejects ALLOW_UNVERIFIED_ASSETS",
    evidence: "apps/api/src/config/production-guard.ts",
    check(ctx) {
      return needIncludes(ctx, this.evidence, ["unverified_assets", "allowUnverifiedAssets"]);
    },
  },
  {
    id: "findings_unique_tenant_fingerprint",
    status: "PASS",
    label: "Findings unique (tenantId, fingerprint)",
    evidence: "apps/api/prisma/schema.prisma",
    check(ctx) {
      return needIncludes(ctx, this.evidence, ["@@unique([tenantId, fingerprint])"]);
    },
  },
  {
    id: "security_definer_search_path",
    status: "PASS",
    label: "SECURITY DEFINER functions set search_path",
    evidence: "apps/api/prisma/migrations/20260917150000_strict_finding_unique_definer/migration.sql",
    check(ctx) {
      return needIncludes(ctx, this.evidence, ["SECURITY DEFINER", "search_path"]);
    },
  },
  {
    id: "session_jti_revoked_logout",
    status: "PASS",
    label: "Session jti revoked on logout",
    evidence: "apps/api/src/modules/auth/auth.service.ts",
    check(ctx) {
      const a = needIncludes(ctx, this.evidence, ["revokeJti"]);
      if (a) return a;
      return needFile(ctx, "apps/api/prisma/migrations/20260919200000_session_revocations/migration.sql");
    },
  },
  {
    id: "ownership_required_scan",
    status: "PASS",
    label: "Ownership required before scan (flag off)",
    evidence: "apps/api/src/modules/scans/scan-ownership.ts",
    check(ctx) {
      return needIncludes(ctx, this.evidence, ["assertAssetOwnershipForScan"]);
    },
  },
  {
    id: "corpus_gate_ge_26",
    status: "PASS",
    label: "Corpus gate file exists and lists ≥26 positives",
    evidence: "packages/blockchain-engine/src/corpus-gate.test.ts",
    check(ctx) {
      const a = needFile(ctx, this.evidence);
      if (a) return a;
      const b = needFile(ctx, "packages/traditional-engine/src/corpus-gate.test.ts");
      if (b) return b;
      const { n, err } = countCorpusPositives(ctx);
      if (err) return err;
      if (n < 26) return `corpus positives ${n} < 26`;
      return null;
    },
  },
  {
    id: "compose_migrate_vs_app_role",
    status: "PASS",
    label: "Compose prod-sim splits migrate owner vs api app-role",
    evidence: "docker-compose.prod-sim.yml",
    check(ctx) {
      const miss = needFile(ctx, this.evidence);
      if (miss) return miss;
      const text = ctx.read(this.evidence) ?? "";
      if (!text.includes("MIGRATE_DATABASE_URL")) return "compose missing MIGRATE_DATABASE_URL";
      if (!/api:[\s\S]*DATABASE_URL:\s*\$\{DATABASE_URL\}/.test(text)) {
        return "api DATABASE_URL not wired to ${DATABASE_URL}";
      }
      return null;
    },
  },
  {
    id: "backup_refuses_app_role",
    status: "PASS",
    label: "Backup script refuses omnivigil_app",
    evidence: "scripts/backup.mjs",
    check(ctx) {
      return needIncludes(ctx, this.evidence, ["omnivigil_app", "refuse"]);
    },
  },
  {
    id: "self_scan_script",
    status: "PASS",
    label: "self-scan script exists",
    evidence: "scripts/security-self-scan.mjs",
    check(ctx) {
      return needFile(ctx, this.evidence);
    },
  },
  {
    id: "ingest_replay_postgres",
    status: "PASS",
    label: "Ingest replay store is Postgres",
    evidence: "apps/api/prisma/migrations/20260919210000_ingest_replays/migration.sql",
    check(ctx) {
      const a = needIncludes(ctx, this.evidence, ["ingest_replays", "body_hash"]);
      if (a) return a;
      return needIncludes(ctx, "apps/api/src/modules/ingest/ingest-replay.ts", [
        "claimIngestReplay",
        "ingest_replays",
      ]);
    },
  },
  {
    id: "api_worker_non_root",
    status: "PASS",
    label: "api/worker containers non-root",
    evidence: "docker-compose.prod-sim.yml",
    check(ctx) {
      const miss = needFile(ctx, this.evidence);
      if (miss) return miss;
      const text = ctx.read(this.evidence) ?? "";
      for (const name of ["api", "worker"]) {
        const re = new RegExp(`^  ${name}:\\r?\\n([\\s\\S]*?)(?=^  [a-zA-Z0-9_-]+:\\s*$|\\Z)`, "m");
        const block = re.exec(text)?.[1] ?? "";
        const m = block.match(/^\s*user:\s*["']?(\d+)(?::(\d+))?["']?\s*$/m);
        if (!m) return `${name} missing user: non-root`;
        if (Number(m[1]) < 1000) return `${name} user uid ${m[1]} < 1000`;
      }
      return null;
    },
  },
  {
    id: "engine_child_runsc_linux",
    status: "PASS",
    label: "Engine child runsc path exists + CI linux test",
    evidence: "scripts/runsc-engine-child.sh",
    check(ctx) {
      const miss = needFile(ctx, this.evidence);
      if (miss) return miss;
      const wrapper = ctx.read(this.evidence) ?? "";
      if (!wrapper.includes("runsc") || !wrapper.includes("network=none")) {
        return "wrapper missing runsc --network=none";
      }
      const wf = ".github/workflows/ci.yml";
      const wfMiss = needFile(ctx, wf);
      if (wfMiss) return wfMiss;
      const yaml = ctx.read(wf) ?? "";
      if (!yaml.includes("OMNIVIGIL_SANDBOX_RUNTIME=runsc") && !yaml.includes("OMNIVIGIL_SANDBOX_RUNTIME: runsc")) {
        return "ci.yml missing OMNIVIGIL_SANDBOX_RUNTIME=runsc step";
      }
      if (!yaml.includes("runsc") || !yaml.includes("gvisor")) {
        return "ci.yml missing pinned runsc install";
      }
      return null;
    },
  },
  {
    id: "engine_child_host_non_linux",
    status: "RESIDUAL",
    label: "Windows/Darwin host runtime; no user namespace on those OS",
    evidence: "docs/adr/0010-worker-isolation.md",
    check: () => null,
  },
  {
    id: "email_sink_log_default",
    status: "RESIDUAL",
    label: "Email sink is log unless SMTP/WEBHOOK set",
    evidence: "apps/api/src/modules/destinations/mailer.ts",
    check: () => null,
  },
  {
    id: "oidc_jit_off_no_scim",
    status: "RESIDUAL",
    label: "OIDC JIT off (no SCIM)",
    evidence: "apps/api/src/modules/auth/auth.service.ts",
    check: () => null,
  },
  {
    id: "no_customer_managed_kms",
    status: "RESIDUAL",
    label: "No customer-managed KMS",
    evidence: "infra/terraform/modules/kms/",
    check: () => null,
  },
  {
    id: "no_pentest_report",
    status: "RESIDUAL",
    label: "No pentest report in repo",
    evidence: "docs/evidence-pack.md",
    check: () => null,
  },
  {
    id: "ast_not_slither_semgrep",
    status: "RESIDUAL",
    label: "Solidity/TS AST is not Slither/Semgrep",
    evidence: "docs/corpus-gate.md",
    check: () => null,
  },
  {
    id: "hard_delete_not_implemented",
    status: "RESIDUAL",
    label: "Hard-delete of tenant data not implemented",
    evidence: "docs/runbooks/pilot-14d.md",
    check: () => null,
  },
];

export function evaluateScorecard(ctx = createCtx()) {
  /** @type {{ id: string; status: string; label: string; evidence: string; detail: string | null }[]} */
  const results = [];
  for (const row of ROWS) {
    if (row.status === "RESIDUAL") {
      results.push({
        id: row.id,
        status: "RESIDUAL",
        label: row.label,
        evidence: row.evidence,
        detail: null,
      });
      continue;
    }
    const err = row.check(ctx);
    results.push({
      id: row.id,
      status: err ? "FAIL" : "PASS",
      label: row.label,
      evidence: row.evidence,
      detail: err,
    });
  }
  const failed = results.filter((r) => r.status === "FAIL");
  return {
    ok: failed.length === 0,
    pass: results.filter((r) => r.status === "PASS").length,
    residual: results.filter((r) => r.status === "RESIDUAL").length,
    fail: failed.length,
    results,
  };
}

export function formatScorecardMarkdown(evaluation) {
  const lines = [
    "# Production readiness",
    "",
    "| Control | Status | Evidence |",
    "|---------|--------|----------|",
    ...evaluation.results.map((r) => `| ${r.label} | ${r.status} | \`${r.evidence}\` |`),
    "",
    evaluation.ok
      ? `**Result: PASS** (${evaluation.pass} PASS, ${evaluation.residual} RESIDUAL)`
      : `**Result: FAIL** (${evaluation.fail} missing evidence)`,
  ];
  return lines.join("\n");
}

function main() {
  const evaluation = evaluateScorecard(createCtx());
  console.log(formatScorecardMarkdown(evaluation));
  if (!evaluation.ok) {
    for (const r of evaluation.results.filter((x) => x.status === "FAIL")) {
      console.error(`FAIL ${r.id}: ${r.detail}`);
    }
    process.exit(1);
  }
}

const invoked =
  typeof process.argv[1] === "string" && /prod-scorecard\.mjs$/.test(process.argv[1].replace(/\\/g, "/"));
if (invoked) {
  main();
}
