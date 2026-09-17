import { execSync } from "child_process";

export function version(): Buffer {
  return execSync("node -v");
}
