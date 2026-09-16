import type { SourceFile, SourceLanguage } from "./types.js";

const EXT: Record<string, SourceLanguage> = {
  ".ts": "typescript",
  ".tsx": "typescript",
  ".js": "javascript",
  ".jsx": "javascript",
  ".mjs": "javascript",
  ".cjs": "javascript",
  ".py": "python",
  ".go": "go",
  ".java": "java",
  ".tf": "terraform",
  ".graphql": "graphql",
  ".gql": "graphql",
};

export function languageOf(file: SourceFile): SourceLanguage {
  const lower = file.path.replace(/\\/g, "/").toLowerCase();
  const base = lower.split("/").pop() ?? lower;
  if (base === "dockerfile" || base.startsWith("dockerfile.")) return "dockerfile";
  if (base === "package.json" || base === "package-lock.json" || base === "yarn.lock") {
    return "manifest";
  }
  if (base === "requirements.txt" || base === "pyproject.toml" || base === "pipfile") {
    return "manifest";
  }
  if (base === "go.mod" || base === "go.sum" || base === "pom.xml" || base === "gemfile") {
    return "manifest";
  }
  if (
    (lower.endsWith(".yml") || lower.endsWith(".yaml")) &&
    /\b(apiVersion|kind)\s*:/.test(file.content)
  ) {
    return "kubernetes";
  }
  if (
    /openapi|swagger/i.test(base) ||
    /["']swagger["']\s*:/.test(file.content) ||
    /["']openapi["']\s*:/.test(file.content)
  ) {
    return "openapi";
  }
  const dot = base.lastIndexOf(".");
  const ext = dot >= 0 ? base.slice(dot) : "";
  return EXT[ext] ?? "unknown";
}

export function detectLanguages(files: SourceFile[]): SourceLanguage[] {
  return [...new Set(files.map(languageOf))];
}
