import { exec } from "child_process";

export function runShell(line: string): void {
  exec(line);
}
