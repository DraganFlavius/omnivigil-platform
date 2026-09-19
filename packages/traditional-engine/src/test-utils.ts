import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const dir = join(dirname(fileURLToPath(import.meta.url)), "..", "fixtures");

export function loadFixture(name: string): string {
  return readFileSync(join(dir, name), "utf8");
}

export function loadJsCorpus(name: string): string {
  const rel = name.replace(/\\/g, "/");
  if (rel.includes("/")) {
    return readFileSync(join(dir, "corpus", rel), "utf8");
  }
  for (const family of ["js", "public"] as const) {
    try {
      return readFileSync(join(dir, "corpus", family, rel), "utf8");
    } catch {
      /* try next family */
    }
  }
  throw new Error(`missing js corpus fixture: ${name}`);
}
