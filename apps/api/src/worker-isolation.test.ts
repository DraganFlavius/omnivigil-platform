import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const srcRoot = join(process.cwd(), "src");
const engines = /@omnivigil\/(blockchain-engine|traditional-engine)/;

describe("worker process isolation", () => {
  it("WorkerModule and ScanRunnerService do not import analysis engines", () => {
    const files = [
      join(srcRoot, "worker.module.ts"),
      join(srcRoot, "worker.ts"),
      join(srcRoot, "modules", "scans", "scan-runner.service.ts"),
      join(srcRoot, "modules", "scans", "engine-child-run.ts"),
    ];
    const offenders: string[] = [];
    for (const file of files) {
      const text = readFileSync(file, "utf8");
      if (engines.test(text)) offenders.push(file.replace(srcRoot, "src"));
    }
    expect(offenders).toEqual([]);
  });

  it("engine-child may import engines and must not import Prisma or AppModule", () => {
    const text = readFileSync(join(srcRoot, "engine-child.ts"), "utf8");
    expect(engines.test(text)).toBe(true);
    expect(text).not.toMatch(/PrismaService|@prisma\/client|AppModule|WorkerModule|JWT_SECRET|API_KEY_PEPPER/);
  });
});
