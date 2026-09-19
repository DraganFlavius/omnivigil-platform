/**
 * Live demo-scan persist: API + worker + engine-child.
 * OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS=true only in the flag-on process.
 * queued-only is FAIL.
 *
 *   pnpm --filter @omnivigil/api build
 *   node scripts/demo-scan-live.mjs
 */
import { setTimeout as delay } from "node:timers/promises";
import { request, spawnApi } from "./e2e-smoketest.mjs";

export const DEMO_SCAN_LIVE_CMD =
  "pnpm --filter @omnivigil/api build && node scripts/demo-scan-live.mjs";

async function registerAndProject(base, label) {
  const stamp = Date.now();
  const auth = await request(base, "POST", "/v1/auth/register", {
    body: {
      name: `Demo ${label} Tenant`,
      slug: `demo-${label}-${stamp}`,
      ownerName: "Demo Owner",
      ownerEmail: `demo-${label}-${stamp}@example.com`,
      ownerPassword: "Demo-pass-word-1",
    },
  });
  const token = auth.body.accessToken;
  if (!token) throw new Error("register did not return accessToken");
  const project = await request(base, "POST", "/v1/projects", {
    token,
    body: { name: `Demo ${label} ${stamp}`, description: "demo-scan live persist" },
  });
  return { token, projectId: project.body.id };
}

async function waitCompleted(base, token, scanId, stderrBuf) {
  let body = (await request(base, "GET", `/v1/scans/${scanId}`, { token })).body;
  if (body.status === "completed") {
    throw new Error("demo-scan must enqueue only; worker completes the scan");
  }
  const deadline = Date.now() + 120_000;
  while (body.status !== "completed" && body.status !== "failed" && Date.now() < deadline) {
    await delay(500);
    body = (await request(base, "GET", `/v1/scans/${scanId}`, { token })).body;
  }
  if (body.status !== "completed") {
    throw new Error(
      `scan ${scanId} did not complete: ${body.status} ${body.errorMessage ?? ""}\n${(stderrBuf?.text ?? "").slice(-4000)}`,
    );
  }
  return body;
}

async function assertFinding(base, token, projectId, detectorId) {
  const findings = (await request(base, "GET", `/v1/findings?projectId=${projectId}&pageSize=100`, { token }))
    .body;
  const ids = (findings.items ?? []).map((f) => f.detectorId);
  if (!ids.includes(detectorId)) {
    throw new Error(`expected finding ${detectorId}; got [${ids.join(", ")}]`);
  }
  return findings.items.filter((f) => f.detectorId === detectorId);
}

function killPair(child, worker) {
  if (child && !child.killed) child.kill("SIGTERM");
  if (worker && !worker.killed) worker.kill("SIGTERM");
}

/**
 * @returns {{ ok: true, solidity: { scanId: string, assetId: string }, js: { scanId: string, assetId: string }, detectorIds: string[] }}
 */
export async function runDemoScanLive() {
  // 3. Flag off → 403 demo_disabled
  {
    let child = null;
    let worker = null;
    try {
      const spawned = await spawnApi({ OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS: "false" });
      child = spawned.child;
      worker = spawned.worker;
      const { token, projectId } = await registerAndProject(spawned.base, "off");
      const res = await fetch(`${spawned.base}/v1/projects/${projectId}/demo-scan`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ pack: "solidity-reentrancy" }),
      });
      const body = await res.json().catch(() => ({}));
      if (res.status !== 403 || body?.error?.code !== "demo_disabled") {
        throw new Error(
          `flag off expected 403 demo_disabled; got ${res.status} ${JSON.stringify(body)}`,
        );
      }
    } finally {
      killPair(child, worker);
    }
  }

  // 1–2. Flag on → completed + persist detectorIds
  let child = null;
  let worker = null;
  let stderrBuf = { text: "" };
  try {
    const spawned = await spawnApi({ OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS: "true" });
    const base = spawned.base;
    child = spawned.child;
    worker = spawned.worker;
    stderrBuf = spawned.stderrBuf;

    const { token, projectId } = await registerAndProject(base, "on");

    const solidity = await request(base, "POST", `/v1/projects/${projectId}/demo-scan`, {
      token,
      body: { pack: "solidity-reentrancy" },
    });
    if (solidity.status !== 201 && solidity.status !== 200) {
      throw new Error(`demo-scan solidity unexpected status ${solidity.status}`);
    }
    const solidityScan = await waitCompleted(base, token, solidity.body.scanId, stderrBuf);
    await assertFinding(base, token, projectId, "reentrancy-cei");

    const js = await request(base, "POST", `/v1/projects/${projectId}/demo-scan`, {
      token,
      body: { pack: "js-xss" },
    });
    if (js.status !== 201 && js.status !== 200) {
      throw new Error(`demo-scan js unexpected status ${js.status}`);
    }
    const jsScan = await waitCompleted(base, token, js.body.scanId, stderrBuf);
    await assertFinding(base, token, projectId, "xss-dom");

    const result = {
      ok: true,
      solidity: { scanId: solidityScan.id, assetId: solidity.body.assetId },
      js: { scanId: jsScan.id, assetId: js.body.assetId },
      detectorIds: ["reentrancy-cei", "xss-dom"],
    };
    console.log(JSON.stringify(result, null, 2));
    return result;
  } finally {
    killPair(child, worker);
  }
}

const invokedDirectly =
  typeof process.argv[1] === "string" && /demo-scan-live\.mjs$/.test(process.argv[1].replace(/\\/g, "/"));
if (invokedDirectly) {
  runDemoScanLive().catch((error) => {
    console.error("FAIL");
    console.error(error instanceof Error ? error.stack ?? error.message : error);
    console.error(`Prove locally: ${DEMO_SCAN_LIVE_CMD}`);
    process.exit(1);
  });
}
