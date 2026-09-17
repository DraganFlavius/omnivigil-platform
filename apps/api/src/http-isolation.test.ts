import { describe, expect, it } from "vitest";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const srcRoot = join(process.cwd(), "src");
const engines = /@omnivigil\/(blockchain-engine|traditional-engine)/;

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...walk(full));
    else if (full.endsWith(".ts")) out.push(full);
  }
  return out;
}

describe("HTTP process isolation", () => {
  it("AppModule and HTTP controllers do not import analysis engines", () => {
    const files = [
      join(srcRoot, "app.module.ts"),
      join(srcRoot, "main.ts"),
      ...walk(join(srcRoot, "modules")).filter(
        (file) =>
          file.endsWith(".controller.ts") ||
          file.endsWith(".module.ts") ||
          /scans\.service\.ts$/.test(file),
      ),
    ];
    const offenders: string[] = [];
    for (const file of files) {
      const text = readFileSync(file, "utf8");
      if (engines.test(text) || text.includes("engine-child")) offenders.push(file.replace(srcRoot, "src"));
    }
    expect(offenders).toEqual([]);
  });
});
