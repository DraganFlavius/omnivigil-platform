import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import {
  assertComposeProdShape,
  assertEnvExampleRoles,
  assertServiceNonRoot,
  COMPOSE_FILE,
  ENV_EXAMPLE,
  runComposeProdCheck,
  serviceBlock,
} from "./compose-prod-check.mjs";
import { evaluateProdChecks, loadEnvFile } from "./prod-check-rules.mjs";

describe("compose-prod-check", () => {
  it("api/worker DATABASE_URL is omnivigil_app; migrate uses owner MIGRATE_DATABASE_URL", () => {
    const result = runComposeProdCheck();
    assert.equal(result.ok, true);
    const yaml = readFileSync(COMPOSE_FILE, "utf8");
    assert.match(serviceBlock(yaml, "migrate"), /MIGRATE_DATABASE_URL/);
    assert.match(serviceBlock(yaml, "api"), /DATABASE_URL:\s*\$\{DATABASE_URL\}/);
    assert.match(serviceBlock(yaml, "worker"), /DATABASE_URL:\s*\$\{DATABASE_URL\}/);
  });

  it("api and worker set user non-root (uid ≥ 1000)", () => {
    const yaml = readFileSync(COMPOSE_FILE, "utf8");
    const apiUid = assertServiceNonRoot(serviceBlock(yaml, "api"), "api");
    const workerUid = assertServiceNonRoot(serviceBlock(yaml, "worker"), "worker");
    assert.ok(apiUid >= 1000);
    assert.ok(workerUid >= 1000);
    assert.match(serviceBlock(yaml, "api"), /user:\s*["']?65532/);
    assert.match(serviceBlock(yaml, "worker"), /user:\s*["']?65532/);
  });

  it("rejects a compose where api uses MIGRATE_DATABASE_URL", () => {
    const yaml = readFileSync(COMPOSE_FILE, "utf8").replace(
      /(  api:[\s\S]*?DATABASE_URL:\s*)\$\{DATABASE_URL\}/,
      "$1${MIGRATE_DATABASE_URL}",
    );
    assert.throws(() => assertComposeProdShape(yaml), /api must set DATABASE_URL/);
  });

  it(".env.compose.example roles are split", () => {
    assert.doesNotThrow(() => assertEnvExampleRoles(readFileSync(ENV_EXAMPLE, "utf8")));
  });
});

describe("prod-check against .env.compose.example", () => {
  it("PASS when NODE_ENV=production and DATABASE_URL user=omnivigil_app", () => {
    const env = loadEnvFile(ENV_EXAMPLE);
    const evaluation = evaluateProdChecks(env, {
      engineChildExists: true,
      requireEngineChild: false,
    });
    assert.equal(evaluation.ok, true);
    assert.equal(evaluation.checks.find((c) => c.id === "db_role")?.status, "PASS");
    assert.equal(evaluation.checks.find((c) => c.id === "unverified_assets")?.status, "PASS");
    assert.equal(evaluation.checks.find((c) => c.id === "cookie_secure")?.status, "PASS");
  });
});

describe("Prompt 18 production guard still refuses owner URL", () => {
  it("bad fixture still FAIL on db_role", () => {
    const bad = loadEnvFile(join(process.cwd(), "scripts/fixtures/prod-check.bad.env"));
    const evaluation = evaluateProdChecks(bad, { engineChildExists: true });
    assert.equal(evaluation.ok, false);
    assert.equal(evaluation.checks.find((c) => c.id === "db_role")?.status, "FAIL");
  });
});
