import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const dir = join(dirname(fileURLToPath(import.meta.url)), "..", "fixtures", "contracts");

export function loadFixture(name: string): string {
  return readFileSync(join(dir, name), "utf8");
}
