import { exec, execSync } from "child_process";

export function run(cmd: string): void {
  execSync(cmd);
  exec(cmd);
}
