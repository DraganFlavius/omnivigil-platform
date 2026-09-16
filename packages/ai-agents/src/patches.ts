/**
 * Defensive remediation sketches keyed by detector family.
 * These are owner-applied patches, never exploit payloads.
 */
const PATCHES: Record<string, string> = {
  "xss-dom": `// Prefer text over HTML interpolation.
el.textContent = userInput;
res.type("text/plain").send(userInput);`,
  "ssrf-url": `const allowed = new Set(["https://api.partner.example"]);
const target = new URL(input);
if (!allowed.has(target.origin)) throw new Error("url not allowlisted");
await fetch(target);`,
  "sql-concat": `await db.query("SELECT id FROM users WHERE id = $1", [userId]);`,
  "command-injection": `import { execFile } from "node:child_process";
execFile("/usr/bin/safe-tool", [allowlistedArg], callback);`,
  "open-redirect": `const next = allowlistedPaths.has(req.query.next) ? req.query.next : "/home";
res.redirect(next);`,
  "jwt-misconfiguration": `jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["RS256"] });`,
  "csrf-missing": `app.use(csrf({ cookie: { httpOnly: true, sameSite: "strict", secure: true } }));`,
  "reentrancy-cei": `balances[msg.sender] = 0;
(bool ok,) = msg.sender.call{value: amount}("");
require(ok);`,
  "api-idor": `const row = await db.order.findFirst({ where: { id, ownerId: req.user.id } });
if (!row) return res.status(404).end();`,
  "dockerfile-root": `USER 65532:65532
FROM node:22.11.0-alpine@sha256:...`,
  "k8s-privileged": `securityContext:
  runAsNonRoot: true
  allowPrivilegeEscalation: false
  privileged: false`,
};

export function patchFor(detectorId: string): string | null {
  if (PATCHES[detectorId]) return PATCHES[detectorId]!;
  const family = detectorId.split("-")[0] ?? detectorId;
  const hit = Object.entries(PATCHES).find(([k]) => k.startsWith(family));
  return hit?.[1] ?? null;
}

export function ownerActionFor(detectorId: string, recommendation: string): string {
  const prefix =
    detectorId === "dast-coverage-gap"
      ? "Attach sources or an OpenAPI document; do not enable live attack DAST."
      : recommendation;
  return `${prefix} Assign an owner, add a regression test, and re-scan. OmniVigil does not supply exploit code.`;
}
