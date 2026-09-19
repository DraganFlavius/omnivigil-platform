import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "fixtures");
const dir = join(root, "contracts");

export type CorpusFamily = "reentrancy" | "access" | "defi" | "public";

export function loadFixture(name: string): string {
  return readFileSync(join(dir, name), "utf8");
}

export function loadCorpusSource(name: string, family: CorpusFamily = "reentrancy"): string {
  return readFileSync(join(root, "corpus", family, name), "utf8");
}

export function loadAstFixture(name: string): {
  compiler?: { version?: string };
  solcVersion?: string;
  sources: Record<string, { ast?: unknown; content?: string; id?: number }>;
} {
  return JSON.parse(readFileSync(join(root, "ast", name), "utf8")) as {
    compiler?: { version?: string };
    solcVersion?: string;
    sources: Record<string, { ast?: unknown; content?: string; id?: number }>;
  };
}

export function loadCorpusAst(
  name: string,
  family: CorpusFamily = "reentrancy",
): {
  compiler?: { version?: string };
  solcVersion?: string;
  sources: Record<string, { ast?: unknown; content?: string; id?: number }>;
} {
  return JSON.parse(readFileSync(join(root, "corpus", family, name), "utf8")) as {
    compiler?: { version?: string };
    solcVersion?: string;
    sources: Record<string, { ast?: unknown; content?: string; id?: number }>;
  };
}

export function astFixtureFiles(fixture: { sources: Record<string, { content?: string }> }): { path: string; content: string }[] {
  return Object.entries(fixture.sources).map(([path, entry]) => ({
    path,
    content: (entry.content ?? loadSourceBeside(path)).replace(/\r\n/g, "\n"),
  }));
}

function loadSourceBeside(path: string): string {
  const base = path.split(/[/\\]/).pop() ?? path;
  for (const family of ["reentrancy", "access", "defi", "public"] as const) {
    try {
      return loadCorpusSource(base, family);
    } catch {
      /* try next */
    }
  }
  return loadFixture(base);
}
