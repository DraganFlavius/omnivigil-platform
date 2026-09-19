import { basename, isAbsolute, resolve, sep } from "node:path";
import { tmpdir } from "node:os";
import { AppError, type SandboxRuntime } from "@omnivigil/core";
import { basenameOf, isAllowedAnalyzer } from "./allowlist.js";

export interface SandboxLimits {
  timeoutMs: number;
  maxStdoutBytes: number;
  maxStderrBytes: number;
  memoryMb: number;
  cpus: number;
}

export interface SandboxPolicy {
  runtime: SandboxRuntime;
  network: "none";
  readOnlyRoot: true;
  dropAllCapabilities: true;
  noNewPrivileges: true;
  limits: SandboxLimits;
  workdir: string;
}

export const DEFAULT_LIMITS: SandboxLimits = {
  timeoutMs: 45_000,
  maxStdoutBytes: 2_000_000,
  maxStderrBytes: 500_000,
  memoryMb: 512,
  cpus: 1,
};

const SHELL_META = /[|&;`$<>\n\r]/;

export type EngineChildRuntime = "host" | "runsc";

export function resolveRuntime(raw?: string): SandboxRuntime {
  if (raw === "gvisor" || raw === "firecracker" || raw === "process") return raw;
  if (raw === "runsc") return "gvisor";
  if (raw === "host") return "process";
  return "process";
}

/** Engine-child isolation: only exact `runsc` opts into gVisor; everything else stays host spawn. */
export function resolveEngineChildRuntime(
  raw: string | undefined = process.env.OMNIVIGIL_SANDBOX_RUNTIME,
): EngineChildRuntime {
  return raw === "runsc" ? "runsc" : "host";
}

export function allowEngineChildHostFallback(
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  return env.OMNIVIGIL_SANDBOX_FALLBACK === "host";
}

export function sandboxWorkRoot(): string {
  return process.env.OMNIVIGIL_SANDBOX_WORKDIR ?? resolve(tmpdir(), "omnivigil-sandbox");
}

export function assertSafeArg(arg: string): void {
  if (arg.length > 8_000) {
    throw new AppError("validation_error", "sandbox argument exceeds length limit");
  }
  if (arg.includes("\0") || SHELL_META.test(arg)) {
    throw new AppError("validation_error", "sandbox argument contains shell metacharacters");
  }
}

function isUnder(parent: string, child: string): boolean {
  const root = resolve(parent);
  const value = resolve(child);
  return value === root || value.startsWith(root.endsWith(sep) ? root : root + sep);
}

export function assertSafeCwd(cwd: string | undefined): string {
  const resolved = resolve(cwd ?? sandboxWorkRoot());
  const extra = process.env.OMNIVIGIL_SANDBOX_WORKDIR;
  const allowed = [sandboxWorkRoot(), tmpdir(), extra].filter((v): v is string => Boolean(v));
  if (!allowed.some((root) => isUnder(root, resolved))) {
    throw new AppError("validation_error", "sandbox working directory is outside the jail");
  }
  return resolved;
}

export function assertAnalyzerCommand(command: string): string {
  const base = basenameOf(command);
  if (!isAllowedAnalyzer(command)) {
    throw new AppError("forbidden", `analyzer '${base}' is not on the sandbox allowlist`);
  }
  if (command.includes("\0") || SHELL_META.test(command)) {
    throw new AppError("validation_error", "analyzer command contains shell metacharacters");
  }
  if (isAbsolute(command)) {
    const name = basename(command).replace(/\.exe$/i, "").toLowerCase();
    if (name !== base) {
      throw new AppError("forbidden", "analyzer path does not match allowlisted basename");
    }
  }
  return command;
}

export function buildPolicy(overrides: Partial<SandboxLimits> & { cwd?: string } = {}): SandboxPolicy {
  return {
    runtime: resolveRuntime(process.env.OMNIVIGIL_SANDBOX_RUNTIME),
    network: "none",
    readOnlyRoot: true,
    dropAllCapabilities: true,
    noNewPrivileges: true,
    limits: {
      ...DEFAULT_LIMITS,
      timeoutMs: overrides.timeoutMs ?? DEFAULT_LIMITS.timeoutMs,
      maxStdoutBytes: overrides.maxStdoutBytes ?? DEFAULT_LIMITS.maxStdoutBytes,
      maxStderrBytes: overrides.maxStderrBytes ?? DEFAULT_LIMITS.maxStderrBytes,
      memoryMb: overrides.memoryMb ?? DEFAULT_LIMITS.memoryMb,
      cpus: overrides.cpus ?? DEFAULT_LIMITS.cpus,
    },
    workdir: assertSafeCwd(overrides.cwd),
  };
}

const SECRET_ENV =
  /^(OMNIVIGIL_JWT|OMNIVIGIL_API_KEY|OMNIVIGIL_EVIDENCE|OMNIVIGIL_AI_API|DATABASE_URL|REDIS_URL|AWS_|VAULT_|TOKEN|SECRET|PASSWORD|PRIVATE|PEPPER)/i;

const ENGINE_CHILD_ALLOW = new Set([
  "PATH",
  "PATHEXT",
  "LANG",
  "LC_ALL",
  "NODE_ENV",
  "NO_COLOR",
  "PYTHONDONTWRITEBYTECODE",
  "SYSTEMROOT",
  "WINDIR",
  "COMSPEC",
  "PROCESSOR_ARCHITECTURE",
  "NUMBER_OF_PROCESSORS",
  "OMNIVIGIL_TOOL_PATH",
]);

export function isDeniedChildEnvKey(key: string): boolean {
  const upper = key.toUpperCase();
  if (upper === "DATABASE_URL" || upper === "REDIS_URL") return true;
  if (SECRET_ENV.test(key) || SECRET_ENV.test(upper)) return true;
  if (
    upper.includes("SECRET") ||
    upper.includes("PEPPER") ||
    upper.includes("HMAC") ||
    upper.includes("PASSWORD") ||
    upper.includes("JWT") ||
    upper.includes("API_KEY")
  ) {
    return true;
  }
  return false;
}

export function isolatedEnv(): NodeJS.ProcessEnv {
  const path = process.env.OMNIVIGIL_TOOL_PATH ?? process.env.PATH ?? "";
  const env: NodeJS.ProcessEnv = {
    PATH: path,
    LANG: "C",
    LC_ALL: "C",
    HOME: sandboxWorkRoot(),
    TMPDIR: sandboxWorkRoot(),
    NO_COLOR: "1",
    PYTHONDONTWRITEBYTECODE: "1",
  };
  for (const [key, value] of Object.entries(process.env)) {
    if (isDeniedChildEnvKey(key)) continue;
    if (key.startsWith("OMNIVIGIL_SKIP") || key.startsWith("OMNIVIGIL_SANDBOX")) {
      env[key] = value;
    }
  }
  return env;
}

/** Allowlist env for the analysis engine child. No Prisma, JWT, pepper, or destination keys. */
export function engineChildEnv(jobDir?: string): NodeJS.ProcessEnv {
  const home = jobDir ?? sandboxWorkRoot();
  const env: NodeJS.ProcessEnv = {
    LANG: "C",
    LC_ALL: "C",
    HOME: home,
    TMPDIR: home,
    TEMP: home,
    TMP: home,
    NO_COLOR: "1",
    PYTHONDONTWRITEBYTECODE: "1",
  };
  for (const [key, value] of Object.entries(process.env)) {
    if (value === undefined) continue;
    if (isDeniedChildEnvKey(key)) continue;
    const upper = key.toUpperCase();
    if (ENGINE_CHILD_ALLOW.has(upper) || key.startsWith("OMNIVIGIL_SKIP") || key.startsWith("OMNIVIGIL_SANDBOX")) {
      env[key] = value;
    }
  }
  env.PATH = process.env.OMNIVIGIL_TOOL_PATH ?? process.env.PATH ?? process.env.Path ?? "";
  delete env.DATABASE_URL;
  delete env.OMNIVIGIL_JWT_SECRET;
  delete env.OMNIVIGIL_API_KEY_PEPPER;
  delete env.OMNIVIGIL_EVIDENCE_HMAC_KEY;
  delete env.OMNIVIGIL_AI_API_KEY;
  return env;
}
