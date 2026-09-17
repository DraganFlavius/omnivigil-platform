import { spawn } from "node:child_process";
import { mkdirSync } from "node:fs";
import { AppError } from "@omnivigil/core";
import { basename, resolve } from "node:path";
import {
  assertAnalyzerCommand,
  assertSafeArg,
  assertSafeCwd,
  buildPolicy,
  engineChildEnv,
  isolatedEnv,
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
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result: Omit<SandboxResult, "runtime">) => {
      if (settled) return;
      settled = true;
      resolve(result);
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

/**
 * Spawn `process.execPath engine-child.js <job>` with a secret-stripped env.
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
  const result = await spawnOnce(
    process.execPath,
    [script, jobPath],
    policy,
    cwd,
    undefined,
    engineChildEnv(cwd),
  );
  return { ...result, runtime: "process" };
}
