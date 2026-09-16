import { createHmac, timingSafeEqual } from "node:crypto";

export type GitEvent = "push" | "pull_request" | "merge_request" | "ping" | "unknown";

export interface ParsedGitEvent {
  event: GitEvent;
  shouldScan: boolean;
  ref?: string;
  repository?: string;
}

export function verifyHmacSha256(rawBody: string, secret: string, header: string): boolean {
  const given = header.replace(/^sha256=/i, "").trim();
  const digest = createHmac("sha256", secret).update(rawBody).digest("hex");
  const a = Buffer.from(given, "hex");
  const b = Buffer.from(digest, "hex");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export function parseGithubEvent(eventHeader: string, payload: Record<string, unknown>): ParsedGitEvent {
  const event = eventHeader.toLowerCase();
  if (event === "ping") return { event: "ping", shouldScan: false };
  if (event === "push") {
    return {
      event: "push",
      shouldScan: true,
      ref: typeof payload.ref === "string" ? payload.ref : undefined,
      repository: repoName(payload),
    };
  }
  if (event === "pull_request") {
    const action = String(payload.action ?? "");
    return {
      event: "pull_request",
      shouldScan: action === "opened" || action === "synchronize" || action === "reopened",
      repository: repoName(payload),
    };
  }
  return { event: "unknown", shouldScan: false };
}

export function parseGitlabEvent(eventHeader: string, payload: Record<string, unknown>): ParsedGitEvent {
  const event = eventHeader.toLowerCase();
  if (event.includes("push")) {
    return { event: "push", shouldScan: true, ref: typeof payload.ref === "string" ? payload.ref : undefined };
  }
  if (event.includes("merge")) {
    return { event: "merge_request", shouldScan: true };
  }
  return { event: "unknown", shouldScan: false };
}

function repoName(payload: Record<string, unknown>): string | undefined {
  const repo = payload.repository;
  if (repo && typeof repo === "object" && repo !== null && "full_name" in repo) {
    return String((repo as { full_name?: string }).full_name);
  }
  return undefined;
}
