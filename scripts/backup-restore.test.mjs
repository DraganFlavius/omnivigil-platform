import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const backupJs = join(root, "scripts", "backup.mjs");
const restoreJs = join(root, "scripts", "restore.mjs");
const backupSh = join(root, "scripts", "backup.sh");
const restoreSh = join(root, "scripts", "restore.sh");

const OWNER_URL = "postgresql://omnivigil:owner-cred@127.0.0.1:5433/omnivigil?schema=public";
const APP_URL = "postgresql://omnivigil_app:app-cred@127.0.0.1:5433/omnivigil?schema=public";

function runNode(script, args, env) {
  return spawnSync(process.execPath, [script, ...args], {
    cwd: root,
    env: { ...process.env, ...env },
    encoding: "utf8",
  });
}

describe("backup.sh --dry-run", () => {
  it("prints pg_dump and exits 0 when URL user is omnivigil", () => {
    const result = runNode(backupJs, ["--dry-run"], { MIGRATE_DATABASE_URL: OWNER_URL });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /pg_dump --no-owner --no-acl/);
    assert.match(result.stdout, /artifacts[/\\]backups[/\\]omnivigil-\d{12}\.sql\.gz/);
    assert.match(result.stdout, /postgresql:\/\/omnivigil:/);
  });

  it("exits 1 when URL user is omnivigil_app", () => {
    const result = runNode(backupJs, ["--dry-run"], { MIGRATE_DATABASE_URL: APP_URL });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /omnivigil_app/);
  });

  it("backup.sh wraps backup.mjs", () => {
    assert.match(readFileSync(backupSh, "utf8"), /backup\.mjs/);
  });
});

describe("restore.sh --dry-run", () => {
  const dump = "artifacts/backups/omnivigil-209901011200.sql.gz";

  it("prints psql restore and exits 0 when URL user is omnivigil", () => {
    const result = runNode(restoreJs, ["--dry-run", dump], { MIGRATE_DATABASE_URL: OWNER_URL });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /gzip -dc|psql/);
    assert.match(result.stdout, /run migrate if needed; serve as omnivigil_app/);
  });

  it("exits 1 when URL user is omnivigil_app", () => {
    const result = runNode(restoreJs, ["--dry-run", dump], { MIGRATE_DATABASE_URL: APP_URL });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /omnivigil_app/);
  });

  it("restore.sh wraps restore.mjs", () => {
    assert.match(readFileSync(restoreSh, "utf8"), /restore\.mjs/);
  });
});
