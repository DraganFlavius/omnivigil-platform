import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  createCtx,
  evaluateScorecard,
  PASS_ROWS,
  RESIDUAL_ROWS,
  ROWS,
} from "./prod-scorecard.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const script = join(root, "scripts", "prod-scorecard.mjs");
const doc = join(root, "docs", "production-readiness.md");

describe("prod-scorecard", () => {
  it("exits 0 on current tree", () => {
    const result = spawnSync(process.execPath, [script], {
      cwd: root,
      encoding: "utf8",
      env: { ...process.env, SCORECARD_FIXTURE_MISSING: "" },
    });
    assert.equal(result.status, 0, result.stderr + result.stdout);
    assert.match(result.stdout, /Result: PASS/);
  });

  it("fixture-missing evidence exits 1 then restores (env only)", () => {
    const result = spawnSync(process.execPath, [script], {
      cwd: root,
      encoding: "utf8",
      env: {
        ...process.env,
        SCORECARD_FIXTURE_MISSING: "apps/api/src/app.module.ts",
      },
    });
    assert.equal(result.status, 1, result.stdout);
    assert.match(result.stderr + result.stdout, /FAIL|missing/);
    const again = evaluateScorecard(createCtx(root));
    assert.equal(again.ok, true);
  });

  it("doc lists every PASS and RESIDUAL row", () => {
    const md = readFileSync(doc, "utf8");
    const lines = md.split(/\r?\n/).filter((l) => l.trim());
    assert.ok(lines.length <= 80, `doc has ${lines.length} lines`);
    for (const row of ROWS) {
      assert.ok(md.includes(row.label), `doc missing label: ${row.label}`);
      assert.ok(md.includes(row.status), `doc missing status for ${row.id}`);
    }
    assert.equal(PASS_ROWS.length, 12);
    assert.equal(RESIDUAL_ROWS.length, 7);
  });
});
