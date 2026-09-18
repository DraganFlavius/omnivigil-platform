import { spawn } from "node:child_process";
import { chmodSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, sep } from "node:path";
import { AppError } from "@omnivigil/core";

export const DASHBOARD_PREFIX = "apps/security-dashboard";
export const SOURCE_EXTS = [".ts", ".tsx", ".js", ".jsx"] as const;
const MAX_FILES = 80;
const MAX_FILE_BYTES = 200_000;
const MAX_TOTAL_BYTES = 4_000_000;
const CLONE_TIMEOUT_MS = 60_000;

export interface AllowlistedRepo {
  host: string;
  owner: string;
  name: string;
  cloneUrl: string;
}

export function parseAllowlistedRepo(raw: string): AllowlistedRepo {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new AppError("validation_error", "repository allowlist entry is empty");
  }
  const withoutProto = trimmed.replace(/^https?:\/\//i, "").replace(/\.git$/i, "").replace(/\/+$/, "");
  const parts = withoutProto.split("/").filter(Boolean);
  if (parts.length < 3) {
    throw new AppError("validation_error", "repository allowlist must be host/owner/name");
  }
  const host = parts[0]!.toLowerCase().replace(/^www\./, "");
  if (host !== "github.com") {
    throw new AppError("validation_error", "only github.com may be cloned for source import");
  }
  const owner = parts[1]!;
  const name = parts[2]!;
  if (!/^[A-Za-z0-9._-]+$/.test(owner) || !/^[A-Za-z0-9._-]+$/.test(name)) {
    throw new AppError("validation_error", "illegal repository coordinates");
  }
  return {
    host: "github.com",
    owner,
    name,
    cloneUrl: `https://github.com/${owner}/${name}.git`,
  };
}

export function assertRepoOnAllowlist(candidate: string, allowlist: string): AllowlistedRepo {
  const allowed = parseAllowlistedRepo(allowlist);
  const got = parseAllowlistedRepo(candidate);
  if (
    allowed.host !== got.host ||
    allowed.owner.toLowerCase() !== got.owner.toLowerCase() ||
    allowed.name.toLowerCase() !== got.name.toLowerCase()
  ) {
    throw new AppError("validation_error", "repository is not on the source allowlist");
  }
  return allowed;
}

function isAllowedFile(rel: string): boolean {
  const lower = rel.toLowerCase();
  return SOURCE_EXTS.some((ext) => lower.endsWith(ext));
}

export function collectDashboardSources(
  cloneRoot: string,
  prefix = DASHBOARD_PREFIX,
): Array<{ path: string; content: string }> {
  const root = join(cloneRoot, ...prefix.split("/"));
  const collected: Array<{ path: string; content: string }> = [];
  let total = 0;

  const walk = (dir: string): void => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.name === "node_modules" || entry.name === ".git") continue;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
        continue;
      }
      if (!entry.isFile()) continue;
      const rel = relative(cloneRoot, full).split(sep).join("/");
      if (rel.includes("..") || !rel.startsWith(`${prefix}/`) || !isAllowedFile(rel)) continue;
      const size = statSync(full).size;
      if (size > MAX_FILE_BYTES) continue;
      if (collected.length >= MAX_FILES) return;
      if (total + size > MAX_TOTAL_BYTES) return;
      const content = readFileSync(full, "utf8");
      if (content.includes("\u0000")) continue;
      collected.push({ path: rel, content });
      total += Buffer.byteLength(content, "utf8");
    }
  };

  walk(root);
  return collected;
}

function spawnGit(args: string[], cwd: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn("git", args, {
      cwd,
      shell: false,
      env: {
        PATH: process.env.PATH,
        GIT_TERMINAL_PROMPT: "0",
        GIT_CONFIG_NOSYSTEM: "1",
      },
    });
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new AppError("unprocessable", "git clone timed out"));
    }, CLONE_TIMEOUT_MS);
    child.once("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      if (code === 0) resolve();
      else reject(new AppError("unprocessable", "git clone failed"));
    });
  });
}

export async function cloneAllowlistedRepo(allowlist: string, ref: string): Promise<string> {
  const spec = parseAllowlistedRepo(allowlist);
  if (!/^[A-Za-z0-9._/-]+$/.test(ref) || ref.startsWith("-") || ref.includes("..")) {
    throw new AppError("validation_error", "illegal git ref");
  }
  const parent = mkdtempSync(join(tmpdir(), "ov-src-"));
  chmodSync(parent, 0o700);
  try {
    await spawnGit(
      [
        "clone",
        "--depth",
        "1",
        "--single-branch",
        "--branch",
        ref,
        "--no-recurse-submodules",
        "--",
        spec.cloneUrl,
        "repo",
      ],
      parent,
    );
    return join(parent, "repo");
  } catch (error) {
    rmSync(parent, { recursive: true, force: true });
    throw error;
  }
}

export function removeCloneTree(cloneRoot: string): void {
  const parent = join(cloneRoot, "..");
  rmSync(parent, { recursive: true, force: true });
}
