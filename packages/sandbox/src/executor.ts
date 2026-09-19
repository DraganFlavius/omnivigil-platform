import { spawn } from "node:child_process";
import { accessSync, constants, existsSync, mkdirSync } from "node:fs";
import { AppError } from "@omnivigil/core";
import { basename, delimiter, dirname, isAbsolute, join, resolve } from "node:path";
import {
  allowEngineChildHostFallback,
  assertAnalyzerCommand,
  assertSafeArg,
  assertSafeCwd,
  buildPolicy,
  engineChildEnv,
  isolatedEnv,
  resolveEngineChildRuntime,
  type EngineChildRuntime,
  type SandboxPolicy,
} from "./policy.js";

export interface SandboxRunOptions {
  timeoutMs?: number;
  cwd?: string;
  memoryMb?: number;
  cpus?: number;
  stdin?: string;
}

export interface SandboxResult {
  available: boolean;
  stdout: string;
  stderr: string;
  code: number | null;
  detail?: string;
  runtime: SandboxPolicy["runtime"];
}

export interface EngineChildInvocation {
  command: string;
  args: string[];
  mode: EngineChildRuntime;
}

function allowProcessFallback(): boolean {
  if (process.env.OMNIVIGIL_SANDBOX_ALLOW_PROCESS === "true") return true;
  return process.env.NODE_ENV !== "production";
}

function dockerInvocation(policy: SandboxPolicy, command: string, args: string[]): { command: string; args: string[] } {
  const runtimeFlag = policy.runtime === "gvisor" ? "runsc" : "firecracker";
  return {
    command: "docker",
    args: [
      "run",
      "--rm",
      "--runtime",
      runtimeFlag,
      "--network",
      "none",
      "--read-only",
      "--cap-drop",
      "ALL",
      "--security-opt",
      "no-new-privileges",
      "--memory",
      `${policy.limits.memoryMb}m`,
      "--cpus",
      String(policy.limits.cpus),
      "--user",
      "65534:65534",
      "-v",
      `${policy.workdir}:/work:ro`,
      "-w",
      "/work",
      process.env.OMNIVIGIL_SANDBOX_IMAGE ?? "omnivigil/analyzer:0.1.0",
      command,
      ...args,
    ],
  };
}

function spawnOnce(
  command: string,
  args: string[],
  policy: SandboxPolicy,
  cwd: string,
  stdin?: string,
  envOverride?: NodeJS.ProcessEnv,
): Promise<Omit<SandboxResult, "runtime">> {
  return new Promise((resolvePromise) => {
    let settled = false;
    const finish = (result: Omit<SandboxResult, "runtime">) => {
      if (settled) return;
      settled = true;
      resolvePromise(result);
    };
    try {
      const child = spawn(command, args, {
        cwd,
        windowsHide: true,
        stdio: [stdin != null ? "pipe" : "ignore", "pipe", "pipe"],
        env: envOverride ?? isolatedEnv(),
        shell: false,
      });
      if (stdin != null) {
        child.stdin?.on("error", () => undefined);
        child.stdin?.end(stdin, "utf8");
      }
      let stdout = "";
      let stderr = "";
      child.stdout?.on("data", (chunk: Buffer) => {
        stdout += chunk.toString("utf8");
        if (stdout.length > policy.limits.maxStdoutBytes) {
          stdout = stdout.slice(0, policy.limits.maxStdoutBytes);
          child.kill("SIGKILL");
        }
      });
      child.stderr?.on("data", (chunk: Buffer) => {
        stderr += chunk.toString("utf8");
        if (stderr.length > policy.limits.maxStderrBytes) {
          stderr = stderr.slice(0, policy.limits.maxStderrBytes);
        }
      });
      const timer = setTimeout(() => {
        child.kill("SIGKILL");
        finish({ available: true, stdout, stderr, code: null, detail: "timeout" });
      }, policy.limits.timeoutMs);
      child.on("error", (error: NodeJS.ErrnoException) => {
        clearTimeout(timer);
        finish({
          available: false,
          stdout: "",
          stderr: error.message,
          code: null,
          detail: error.code === "ENOENT" ? "not-installed" : error.message,
        });
      });
      child.on("close", (code) => {
        clearTimeout(timer);
        finish({ available: true, stdout, stderr, code });
      });
    } catch (error) {
      finish({
        available: false,
        stdout: "",
        stderr: error instanceof Error ? error.message : String(error),
        code: null,
        detail: "spawn-failed",
      });
    }
  });
}

export async function runSandboxed(
  command: string,
  args: string[],
  opts: SandboxRunOptions = {},
): Promise<SandboxResult> {
  const analyzer = assertAnalyzerCommand(command);
  for (const arg of args) assertSafeArg(arg);
  const policy = buildPolicy(opts);
  mkdirSync(policy.workdir, { recursive: true });

  if (policy.runtime === "process") {
    const result = await spawnOnce(analyzer, args, policy, policy.workdir, opts.stdin);
    return { ...result, runtime: "process" };
  }

  const docker = dockerInvocation(policy, analyzer, args);
  const isolated = await spawnOnce(docker.command, docker.args, policy, policy.workdir, opts.stdin);
  if (isolated.available || isolated.detail !== "not-installed") {
    return { ...isolated, runtime: policy.runtime };
  }
  if (!allowProcessFallback()) {
    throw new AppError(
      "internal",
      `${policy.runtime} runtime is required in production (docker --runtime=${policy.runtime === "gvisor" ? "runsc" : "firecracker"})`,
    );
  }
  const fallback = await spawnOnce(analyzer, args, policy, policy.workdir, opts.stdin);
  return { ...fallback, runtime: "process", detail: fallback.detail ?? `${policy.runtime}-unavailable-process-fallback` };
}

export function assertEngineChildScript(scriptPath: string): string {
  const resolved = resolve(scriptPath);
  const base = basename(resolved).toLowerCase();
  if (base !== "engine-child.js") {
    throw new AppError("forbidden", "only engine-child.js may be spawned as the analysis child");
  }
  assertSafeArg(resolved);
  return resolved;
}

function isExecutable(path: string): boolean {
  try {
    accessSync(path, constants.X_OK);
    return true;
  } catch {
    try {
      accessSync(path, constants.F_OK);
      return true;
    } catch {
      return false;
    }
  }
}

function findOnPath(bin: string): string | null {
  if (isAbsolute(bin) || bin.includes("/") || bin.includes("\\")) {
    return isExecutable(bin) ? bin : null;
  }
  const pathEnv = process.env.PATH ?? process.env.Path ?? "";
  for (const dir of pathEnv.split(delimiter)) {
    if (!dir) continue;
    const candidate = join(dir, bin);
    if (isExecutable(candidate)) return candidate;
    if (process.platform === "win32") {
      for (const ext of [".exe", ".cmd", ".bat"]) {
        const withExt = candidate + ext;
        if (isExecutable(withExt)) return withExt;
      }
    }
  }
  return null;
}

export function resolveRunscBinary(): string | null {
  return findOnPath(process.env.OMNIVIGIL_RUNSC_BIN ?? "runsc");
}

export function resolveRunscWrapper(): string | null {
  const fromEnv = process.env.OMNIVIGIL_RUNSC_WRAPPER?.trim();
  if (fromEnv) return isExecutable(fromEnv) || existsSync(fromEnv) ? fromEnv : null;
  const candidates = [
    resolve(process.cwd(), "scripts/runsc-engine-child.sh"),
    resolve(dirname(process.cwd()), "scripts/runsc-engine-child.sh"),
  ];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  return null;
}

/**
 * Build the argv used to spawn engine-child (host node or runsc/wrapper).
 * Exported for unit tests that assert runsc/wrapper appears in the command line.
 */
export function buildEngineChildInvocation(
  scriptPath: string,
  jobPath: string,
  cwd: string,
): EngineChildInvocation {
  const script = assertEngineChildScript(scriptPath);
  assertSafeArg(jobPath);
  assertSafeArg(cwd);
  const mode = resolveEngineChildRuntime();
  if (mode === "host") {
    return { command: process.execPath, args: [script, jobPath], mode };
  }
  // Prefer explicit RUNSC_BIN (unit stubs / pinned path) over the shell wrapper.
  const forcedBin = process.env.OMNIVIGIL_RUNSC_BIN?.trim();
  const wrapper = forcedBin ? null : resolveRunscWrapper();
  if (wrapper) {
    const bash = process.platform === "win32" ? "bash" : "/bin/bash";
    return { command: bash, args: [wrapper, script, jobPath], mode };
  }
  const runsc = resolveRunscBinary() ?? forcedBin ?? "runsc";
  const node = process.env.OMNIVIGIL_NODE_BIN ?? process.execPath;
  const args = [
    "--network=none",
    "--rootless=true",
    "do",
    "--quiet",
    "--force-overlay=false",
    "--cwd",
    cwd,
    "--volume",
    `${cwd}:${cwd}`,
    "--volume",
    `${node}:${node}`,
    "--volume",
    `${script}:${script}`,
  ];
  const solc = findOnPath("solc");
  if (solc) {
    args.push("--volume", `${solc}:${solc}`);
  }
  args.push("--", node, script, jobPath);
  return { command: runsc, args, mode };
}

function missingRunscError(): Error {
  return new AppError(
    "internal",
    "OMNIVIGIL_SANDBOX_RUNTIME=runsc but runsc is not installed",
    { scanErrorCode: "scan_child_exit" },
  );
}

/**
 * Spawn engine-child with a secret-stripped env.
 * Default runtime=host (raw node). When OMNIVIGIL_SANDBOX_RUNTIME=runsc, invoke
 * scripts/runsc-engine-child.sh or runsc do --network=none.
 * Findings are read from the job output file by the parent — never from stderr.
 */
export async function runEngineChildNode(
  scriptPath: string,
  jobPath: string,
  opts: SandboxRunOptions = {},
): Promise<SandboxResult> {
  const script = assertEngineChildScript(scriptPath);
  assertSafeArg(jobPath);
  const policy = buildPolicy(opts);
  mkdirSync(policy.workdir, { recursive: true });
  const cwd = assertSafeCwd(opts.cwd ?? policy.workdir);
  const mode = resolveEngineChildRuntime();
  const env = engineChildEnv(cwd);

  if (mode === "host") {
    const result = await spawnOnce(process.execPath, [script, jobPath], policy, cwd, undefined, env);
    return { ...result, runtime: "process" };
  }

  const forcedBin = process.env.OMNIVIGIL_RUNSC_BIN?.trim();
  const runscBin = resolveRunscBinary();
  const wrapper = forcedBin ? null : resolveRunscWrapper();
  if (!runscBin && !wrapper) {
    if (process.env.CI === "true") {
      throw missingRunscError();
    }
    if (allowEngineChildHostFallback()) {
      const fallback = await spawnOnce(process.execPath, [script, jobPath], policy, cwd, undefined, env);
      return {
        ...fallback,
        runtime: "process",
        detail: fallback.detail ?? "runsc-unavailable-host-fallback",
      };
    }
    return {
      available: false,
      stdout: "",
      stderr: "runsc not installed",
      code: null,
      detail: "runsc-missing",
      runtime: "gvisor",
    };
  }

  const invocation = buildEngineChildInvocation(script, jobPath, cwd);
  const result = await spawnOnce(invocation.command, invocation.args, policy, cwd, undefined, env);
  if (!result.available && result.detail === "not-installed") {
    if (process.env.CI === "true") {
      throw missingRunscError();
    }
    if (allowEngineChildHostFallback()) {
      const fallback = await spawnOnce(process.execPath, [script, jobPath], policy, cwd, undefined, env);
      return {
        ...fallback,
        runtime: "process",
        detail: fallback.detail ?? "runsc-unavailable-host-fallback",
      };
    }
    return { ...result, detail: "runsc-missing", runtime: "gvisor" };
  }
  return { ...result, runtime: "gvisor" };
}
