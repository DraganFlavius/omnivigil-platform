import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "fixtures");
const dir = join(root, "contracts");

export function loadFixture(name: string): string {
  return readFileSync(join(dir, name), "utf8");
}

export function loadAstFixture(name: string): {
  solcVersion?: string;
  sources: Record<string, { ast?: unknown; content?: string }>;
} {
  return JSON.parse(readFileSync(join(root, "ast", name), "utf8")) as {
    solcVersion?: string;
    sources: Record<string, { ast?: unknown; content?: string }>;
  };
}

export function astFixtureFiles(fixture: { sources: Record<string, { content?: string }> }): { path: string; content: string }[] {
  return Object.entries(fixture.sources).map(([path, entry]) => ({
    path,
    content: entry.content ?? "",
  }));
}

