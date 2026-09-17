import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { PrismaClient } from "@prisma/client";

function hydrateDatabaseUrlFromDotenv(): void {
  if (process.env.DATABASE_URL) return;
  for (const file of [join(process.cwd(), ".env"), join(process.cwd(), "../../.env")]) {
    if (!existsSync(file)) continue;
    const match = readFileSync(file, "utf8").match(/^DATABASE_URL=(.+)$/m);
    const value = match?.[1]?.trim().replace(/^["']|["']$/g, "");
    if (value) {
      process.env.DATABASE_URL = value;
      return;
    }
  }
}

hydrateDatabaseUrlFromDotenv();

export function liveDatabaseUrl(): string {
  return process.env.OMNIVIGIL_APP_DATABASE_URL || process.env.DATABASE_URL || "";
}

export function ownerDatabaseUrl(): string {
  return process.env.DATABASE_URL || "";
}

export function looksLikePostgres(url: string): boolean {
  return /^postgres(ql)?:\/\//.test(url);
}

export async function connectLivePrisma(url: string): Promise<PrismaClient | null> {
  if (!looksLikePostgres(url)) return null;
  try {
    const { PrismaClient } = await import("@prisma/client");
    const prisma = new PrismaClient({ datasourceUrl: url });
    await prisma.$connect();
    return prisma;
  } catch {
    return null;
  }
}

export function newLiveIds() {
  return {
    tenantId: randomUUID(),
    projectId: randomUUID(),
    assetId: randomUUID(),
    scanA: randomUUID(),
    scanB: randomUUID(),
  };
}
