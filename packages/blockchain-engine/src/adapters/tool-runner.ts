import { runSandboxed } from "@omnivigil/sandbox";

export interface RunToolOptions {
  timeoutMs?: number;
  cwd?: string;
  stdin?: string;
}

export interface CliResult {
  available: boolean;
  stdout: string;
  stderr: string;
  code: number | null;
  detail?: string;
}

export async function runTool(
  command: string,
  args: string[],
  opts: RunToolOptions = {},
): Promise<CliResult> {
  const result = await runSandboxed(command, args, {
    timeoutMs: opts.timeoutMs,
    cwd: opts.cwd,
    stdin: opts.stdin,
  });
  return {
    available: result.available,
    stdout: result.stdout,
    stderr: result.stderr,
    code: result.code,
    detail: result.detail,
  };
}
