import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "fixtures");
const dir = join(root, "contracts");

export function loadFixture(name: string): string {
  return readFileSync(join(dir, name), "utf8");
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

function fixtureSourceName(path: string): string {
  return path.split(/[/\\]/).pop() ?? path;
}

export function astFixtureFiles(fixture: { sources: Record<string, { content?: string }> }): { path: string; content: string }[] {
  return Object.entries(fixture.sources).map(([path, entry]) => ({
    path,
    content: (entry.content ?? loadFixture(fixtureSourceName(path))).replace(/\r\n/g, "\n"),
  }));
}
