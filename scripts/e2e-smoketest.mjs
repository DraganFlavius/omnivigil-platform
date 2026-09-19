/**
 * E2E platform smoke: register → assets → orchestrated scan → attack graph →
 * SARIF/PDF export → Prometheus counters.
 *
 *   E2E_BASE_URL=http://127.0.0.1:8080 node scripts/e2e-smoketest.mjs
 *   E2E_REQUIRE=true pnpm e2e   # spawn local API from dist (needs DATABASE_URL)
 */
import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { createServer } from "node:net";
import { dirname, join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const requireE2E = process.env.E2E_REQUIRE === "true";

function jsonHeaders(token) {
  return {
    "content-type": "application/json",
    ...(token ? { authorization: `Bearer ${token}` } : {}),
  };
}

async function request(base, method, path, { token, body, raw } = {}) {
  const res = await fetch(`${base}${path}`, {
    method,
    headers: raw ? { ...(token ? { authorization: `Bearer ${token}` } : {}) } : jsonHeaders(token),
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let parsed = text;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    parsed = text;
  }
  if (!res.ok) {
    const msg = typeof parsed === "object" && parsed?.error?.message ? parsed.error.message : text;
    throw new Error(`${method} ${path} -> ${res.status}: ${msg}`);
  }
  return { status: res.status, headers: res.headers, body: parsed, text };
}

function sumMetric(promText, name) {
  let total = 0;
  for (const line of promText.split("\n")) {
    if (!line || line.startsWith("#")) continue;
    if (!line.startsWith(name)) continue;
    const parts = line.trim().split(/\s+/);
    const n = Number(parts[parts.length - 1]);
    if (Number.isFinite(n)) total += n;
  }
  return total;
}

async function freePort() {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
    srv.on("error", reject);
  });
}

async function waitForHealth(base, timeoutMs = 60_000) {
  const start = Date.now();
  let last = "";
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`${base}/health`);
      if (res.ok) return;
      last = await res.text();
    } catch (error) {
      last = error instanceof Error ? error.message : String(error);
    }
    await delay(400);
  }
  throw new Error(`API did not become healthy at ${base}: ${last}`);
}

function e2eEnv(port, metricsPort) {
  return {
    ...process.env,
    NODE_ENV: "test",
    OMNIVIGIL_HTTP_HOST: "127.0.0.1",
    OMNIVIGIL_HTTP_PORT: String(port),
    OMNIVIGIL_METRICS_PORT: String(metricsPort),
    OMNIVIGIL_WORKER_POLL_MS: "200",
    OMNIVIGIL_RATE_LIMIT_IP_PER_MIN: "1000",
    OMNIVIGIL_RATE_LIMIT_USER_PER_MIN: "1000",
    OMNIVIGIL_RATE_LIMIT_TENANT_PER_MIN: "2000",
    OMNIVIGIL_RATE_LIMIT_SCAN_PER_MIN: "100",
    OMNIVIGIL_SKIP_EXTERNAL_TOOLS: "true",
    OMNIVIGIL_SANDBOX_RUNTIME: "process",
    OMNIVIGIL_SANDBOX_ALLOW_PROCESS: "true",
    OMNIVIGIL_JWT_SECRET: process.env.OMNIVIGIL_JWT_SECRET || "e2e-jwt-secret-must-be-at-least-32b",
    OMNIVIGIL_API_KEY_PEPPER: process.env.OMNIVIGIL_API_KEY_PEPPER || "e2e-pepper-secret-must-be-32bytes",
    OMNIVIGIL_LOG_LEVEL: "warn",
    DATABASE_URL:
      process.env.DATABASE_URL || "postgresql://omnivigil:omnivigil@localhost:5433/omnivigil?schema=public",
  };
}

function spawnNode(script, cwd, env, stderrBag) {
  const child = spawn(process.execPath, [script], {
    cwd,
    env,
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.on("error", (err) => {
    stderrBag.text += `spawn error: ${err.message}\n`;
  });
  child.stderr?.on("data", (chunk) => {
    stderrBag.text += String(chunk);
  });
  child.stdout?.on("data", (chunk) => {
    stderrBag.text += String(chunk);
  });
  return child;
}

async function spawnWorker(env, apiDir, distWorker, workerMetrics, stderrBag) {
  if (!existsSync(distWorker)) {
    throw new Error(`missing ${distWorker}; nest build must emit dist/worker.js`);
  }
  const worker = spawnNode(distWorker, apiDir, env, stderrBag);
  try {
    await waitForHealth(workerMetrics, 60_000);
  } catch (error) {
    worker.kill("SIGTERM");
    throw new Error(
      `${error instanceof Error ? error.message : error}\n${stderrBag.text.slice(-2000)}`,
    );
  }
  return worker;
}

/** Spawn API + worker. Optional envOverrides (e.g. OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS). */
export async function spawnApi(envOverrides = {}) {
  const port = Number(process.env.OMNIVIGIL_HTTP_PORT) || (await freePort());
  const metricsPort = await freePort();
  const env = { ...e2eEnv(port, metricsPort), ...envOverrides };
  const apiDir = join(root, "apps", "api");
  const distMain = join(apiDir, "dist", "main.js");
  const distWorker = join(apiDir, "dist", "worker.js");
  if (!existsSync(distMain)) {
    throw new Error(`missing ${distMain}; build the API first`);
  }
  const stderrBag = { text: "" };
  const child = spawnNode(distMain, apiDir, env, stderrBag);
  const base = `http://127.0.0.1:${port}`;
  const workerMetrics = `http://127.0.0.1:${metricsPort}`;
  try {
    await waitForHealth(base);
  } catch (error) {
    child.kill("SIGTERM");
    throw new Error(`${error instanceof Error ? error.message : error}\n${stderrBag.text.slice(-2000)}`);
  }
  const worker = await spawnWorker(env, apiDir, distWorker, workerMetrics, stderrBag).catch((error) => {
    child.kill("SIGTERM");
    throw error;
  });
  return { base, child, worker, workerMetrics, stderrBag };
}

export async function runPlatformSmoke() {
  let child = null;
  let worker = null;
  let stderrBag = { text: "" };
  let base = process.env.E2E_BASE_URL?.replace(/\/$/, "");
  let metricsBase = process.env.E2E_WORKER_METRICS_URL?.replace(/\/$/, "") || base;
  try {
    if (!base) {
      try {
        const spawned = await spawnApi();
        base = spawned.base;
        metricsBase = spawned.workerMetrics;
        child = spawned.child;
        worker = spawned.worker;
        stderrBag = spawned.stderrBag;
      } catch (error) {
        if (!requireE2E) {
          console.log(
            JSON.stringify({
              skipped: true,
              reason: error instanceof Error ? error.message : String(error),
            }),
          );
          return { skipped: true };
        }
        throw error;
      }
    } else {
      await waitForHealth(base);
    }

    const metricsBefore = sumMetric((await request(metricsBase, "GET", "/metrics")).text, "omnivigil_findings_identified_total");
    const scansBefore = sumMetric((await request(metricsBase, "GET", "/metrics")).text, "omnivigil_scan_duration_seconds_count");

    const stamp = Date.now();
    const auth = await request(base, "POST", "/v1/auth/register", {
      body: {
        name: "E2E Tenant",
        slug: `e2e-tenant-${stamp}`,
        ownerName: "E2E Owner",
        ownerEmail: `e2e-${stamp}@example.com`,
        ownerPassword: "E2e-pass-word-1",
      },
    });
    const token = auth.body.accessToken;
    if (!token) throw new Error("register did not return accessToken");

    const project = await request(base, "POST", "/v1/projects", {
      token,
      body: { name: "E2E Dummy Target", description: "Owner-only smoke target" },
    });
    const projectId = project.body.id;

    const vaultSrc = readFileSync(
      join(root, "packages", "blockchain-engine", "fixtures", "contracts", "ReentrancyVulnerable.sol"),
      "utf8",
    );
    const appSrc = readFileSync(join(root, "packages", "traditional-engine", "fixtures", "app.ts"), "utf8");

    await request(base, "POST", `/v1/projects/${projectId}/assets`, {
      token,
      body: {
        name: "dummy-vault",
        type: "contract",
        config: {
          chainId: 1,
          address: "0x0000000000000000000000000000000000000001",
          vm: "evm",
          sources: { "ReentrancyVulnerable.sol": vaultSrc },
        },
      },
    });
    await request(base, "POST", `/v1/projects/${projectId}/assets`, {
      token,
      body: {
        name: "dummy-portal",
        type: "web_app",
        config: {
          baseUrl: "https://example.com",
          environment: "development",
          sources: { "app.ts": appSrc },
        },
      },
    });

    const scan = await request(base, "POST", "/v1/scans", {
      token,
      body: { projectId, engine: "orchestrated", trigger: "api", priorityWeight: 9 },
    });
    let scanBody = scan.body;
    if (scanBody.status === "completed") {
      throw new Error("HTTP POST /v1/scans must enqueue only; worker completes the scan");
    }
    const deadline = Date.now() + 90_000;
    while (scanBody.status !== "completed" && scanBody.status !== "failed" && Date.now() < deadline) {
      await delay(500);
      scanBody = (await request(base, "GET", `/v1/scans/${scanBody.id}`, { token })).body;
    }
    if (scanBody.status !== "completed") {
      throw new Error(
        `scan did not complete: ${scanBody.status} ${scanBody.errorMessage ?? ""}\n${stderrBag.text.slice(-4000)}`,
      );
    }

    const workflow = (await request(base, "GET", `/v1/scans/${scanBody.id}/workflow`, { token })).body;
    const stageNames = Object.keys(workflow.stages ?? {});
    if (!stageNames.includes("attack_graph") && !stageNames.includes("deduplicate")) {
      throw new Error(`workflow missing correlation stages: ${stageNames.join(",")}`);
    }

    const findings = (await request(base, "GET", `/v1/findings?projectId=${projectId}&pageSize=100`, { token })).body;
    if (!findings.total || findings.items.length === 0) {
      throw new Error("expected findings from dummy scan");
    }
    const clustered = findings.items.filter((f) => typeof f.clusterKey === "string" && f.clusterKey.length > 0);
    if (clustered.length === 0) throw new Error("expected clustered findings");

    const paths = (await request(base, "GET", `/v1/attack-paths?projectId=${projectId}`, { token })).body;
    if (!Array.isArray(paths) || paths.length === 0) {
      throw new Error("expected attack graph narratives");
    }

    const sarif = await request(base, "POST", "/v1/reports", {
      token,
      body: { projectId, scanId: scanBody.id, format: "sarif", title: "E2E SARIF" },
    });
    const pdf = await request(base, "POST", "/v1/reports", {
      token,
      body: { projectId, scanId: scanBody.id, format: "pdf", title: "E2E PDF" },
    });
    const sarifFile = await request(base, "GET", `/v1/reports/${sarif.body.id}/download`, { token, raw: true });
    const pdfFile = await request(base, "GET", `/v1/reports/${pdf.body.id}/download`, { token, raw: true });
    if (!String(sarifFile.text).includes("sarif") && !String(sarifFile.text).includes("runs")) {
      throw new Error("SARIF download did not look like SARIF 2.1");
    }
    if (!pdfFile.text || pdfFile.text.length < 8) {
      throw new Error("PDF download was empty");
    }

    const metricsAfter = (await request(metricsBase, "GET", "/metrics")).text;
    const findingsAfter = sumMetric(metricsAfter, "omnivigil_findings_identified_total");
    const scansAfter = sumMetric(metricsAfter, "omnivigil_scan_duration_seconds_count");
    if (findingsAfter <= metricsBefore) {
      throw new Error(`expected findings counter to increase (${metricsBefore} -> ${findingsAfter})`);
    }
    if (scansAfter <= scansBefore) {
      throw new Error(`expected scan duration count to increase (${scansBefore} -> ${scansAfter})`);
    }

    const result = {
      ok: true,
      scanId: scanBody.id,
      findings: findings.total,
      attackPaths: paths.length,
      clustered: clustered.length,
      metrics: { findings: findingsAfter, scans: scansAfter },
    };
    console.log(JSON.stringify(result, null, 2));
    return result;
  } finally {
    if (child && !child.killed) {
      child.kill("SIGTERM");
    }
    if (worker && !worker.killed) {
      worker.kill("SIGTERM");
    }
  }
}

const invokedDirectly =
  typeof process.argv[1] === "string" && /e2e-smoketest\.mjs$/.test(process.argv[1].replace(/\\/g, "/"));
if (invokedDirectly) {
  runPlatformSmoke().catch((error) => {
    console.error(error instanceof Error ? error.stack ?? error.message : error);
    process.exit(1);
  });
}

export { request, waitForHealth, freePort, e2eEnv, root as e2eRoot };
