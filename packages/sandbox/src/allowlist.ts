/** Analyzer / decompiler binaries that may run inside the sandbox. Never a shell, curl, or network client.
 * The analysis engine child is spawned as `process.execPath engine-child.js` (host)
 * or via `scripts/runsc-engine-child.sh` / runsc when OMNIVIGIL_SANDBOX_RUNTIME=runsc,
 * not via this analyzer allowlist.
 */
export const ALLOWED_ANALYZERS = [
  "slither",
  "aderyn",
  "mythril",
  "myth",
  "halmos",
  "heimdall",
  "semgrep",
  "codeql",
  "trivy",
  "checkov",
  "nuclei",
  "solc",
] as const;

export type AllowedAnalyzer = (typeof ALLOWED_ANALYZERS)[number];

const ALLOWED = new Set<string>(ALLOWED_ANALYZERS);

export function basenameOf(command: string): string {
  const normalized = command.replace(/\\/g, "/");
  const base = normalized.split("/").pop() ?? normalized;
  return base.replace(/\.exe$/i, "").toLowerCase();
}

export function isAllowedAnalyzer(command: string): boolean {
  return ALLOWED.has(basenameOf(command));
}
