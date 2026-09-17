import { randomBytes, randomUUID } from "node:crypto";
import type { Prisma, PrismaClient } from "@prisma/client";
import type { AuthenticatedPrincipal } from "@omnivigil/core";
import { encryptSecret } from "../common/crypto";
import {
  connectLivePrisma,
  liveDatabaseUrl,
  looksLikePostgres,
  ownerDatabaseUrl,
} from "../prisma/live-pg";
import type { PrismaService } from "../prisma/prisma.service";

export const ADVERSARY_PEPPER = "adversary-pepper-must-be-32bytesx";

export interface HostileWorld {
  tenantA: string;
  tenantB: string;
  userA: string;
  userB: string;
  projectA: string;
  projectB: string;
  assetA: string;
  assetB: string;
  scanA: string;
  scanB: string;
  findingA: string;
  findingB: string;
  fpA: string;
  fpB: string;
  ingestKeyA: string;
  ingestPrefixA: string;
  ingestSecretA: string;
  ingestLive: boolean;
}

export function requireLiveDatabaseUrl(skip: () => void): string {
  const url = ownerDatabaseUrl() || liveDatabaseUrl();
  if (!looksLikePostgres(url)) {
    if (process.env.CI === "true" || process.env.CI === "1") {
      throw new Error("Postgres unreachable: DATABASE_URL is missing");
    }
    skip();
    return "";
  }
  return url;
}

export function principalFor(tenantId: string, userId: string): AuthenticatedPrincipal {
  return {
    userId,
    tenantId,
    email: `owner-${tenantId.slice(0, 8)}@example.com`,
    name: "Owner",
    role: "owner",
    authMethod: "jwt",
  };
}

export function bindTenantMethods(client: PrismaClient, setLocalAppRole: boolean): PrismaService {
  const withTenant = async <T>(
    tenantId: string,
    fn: (tx: Prisma.TransactionClient) => Promise<T>,
    opts?: { userId?: string },
  ): Promise<T> =>
    client.$transaction(async (tx) => {
      if (setLocalAppRole) {
        await tx.$executeRawUnsafe(`SET LOCAL ROLE omnivigil_app`);
      }
      await tx.$executeRaw`SELECT set_config('app.current_tenant_id', ${tenantId}, true)`;
      if (opts?.userId) {
        await tx.$executeRaw`SELECT set_config('app.current_user_id', ${opts.userId}, true)`;
      }
      return fn(tx);
    });
  const withIdentityLookup = async <T>(fn: (tx: Prisma.TransactionClient) => Promise<T>): Promise<T> =>
    client.$transaction(async (tx) => {
      if (setLocalAppRole) {
        await tx.$executeRawUnsafe(`SET LOCAL ROLE omnivigil_app`);
      }
      await tx.$executeRaw`SELECT set_config('app.identity_lookup', 'on', true)`;
      return fn(tx);
    });
  Object.assign(client, { withTenant, withIdentityLookup });
  return client as unknown as PrismaService;
}

export async function inspectAppRole(owner: PrismaClient): Promise<{
  hasAppRole: boolean;
  isSuper: boolean;
  appUrl: string;
  bypassesRls: boolean;
}> {
  const roles = (await owner.$queryRawUnsafe(
    `SELECT current_setting('is_superuser') AS super FROM pg_roles WHERE rolname = current_user`,
  )) as Array<{ super: string }>;
  const appRole = (await owner.$queryRawUnsafe(
    `SELECT rolbypassrls FROM pg_roles WHERE rolname = 'omnivigil_app'`,
  )) as Array<{ rolbypassrls: boolean }>;
  const bypass = (await owner.$queryRawUnsafe(
    `SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user`,
  )) as Array<{ rolbypassrls: boolean }>;
  return {
    hasAppRole: appRole.length > 0,
    isSuper: roles[0]?.super === "on",
    appUrl: process.env.OMNIVIGIL_APP_DATABASE_URL ?? "",
    bypassesRls: bypass[0]?.rolbypassrls === true,
  };
}

export async function hasRelation(owner: PrismaClient, name: string): Promise<boolean> {
  if (!/^[a-z_]+$/.test(name)) {
    throw new Error("invalid relation name");
  }
  const rows = (await owner.$queryRawUnsafe(
    `SELECT COUNT(*)::int AS n FROM information_schema.tables WHERE table_schema = 'public' AND table_name = '${name}'`,
  )) as Array<{ n: number }>;
  return (rows[0]?.n ?? 0) > 0;
}

export async function connectOwnerOrThrow(url: string): Promise<PrismaClient> {
  const owner = await connectLivePrisma(url);
  if (!owner) {
    throw new Error("Postgres unreachable: could not connect DATABASE_URL");
  }
  return owner;
}

function findingRow(opts: {
  id: string;
  tenantId: string;
  projectId: string;
  assetId: string;
  scanId: string;
  fingerprint: string;
  title: string;
}) {
  return {
    id: opts.id,
    tenantId: opts.tenantId,
    projectId: opts.projectId,
    assetId: opts.assetId,
    scanId: opts.scanId,
    firstSeenScanId: opts.scanId,
    lastSeenScanId: opts.scanId,
    title: opts.title,
    description: "adversary isolation fixture",
    severity: "low" as const,
    confidence: 50,
    location: { kind: "source", filePath: "a.ts", startLine: 1, endLine: 1 },
    impact: "n",
    recommendation: "n",
    evidence: {},
    falsePositiveProbability: 10,
    fingerprint: opts.fingerprint,
    detectorId: "adversary-tenancy",
    status: "open" as const,
  };
}

export async function seedHostileTenants(owner: PrismaClient): Promise<HostileWorld> {
  const tenantA = randomUUID();
  const tenantB = randomUUID();
  const userA = randomUUID();
  const userB = randomUUID();
  const projectA = randomUUID();
  const projectB = randomUUID();
  const assetA = randomUUID();
  const assetB = randomUUID();
  const scanA = randomUUID();
  const scanB = randomUUID();
  const findingA = randomUUID();
  const findingB = randomUUID();
  const fpA = "aa".repeat(32);
  const fpB = "bb".repeat(32);
  const marker = `adv-${tenantA.slice(0, 8)}`;
  const ingestSecretA = `ovk_${randomBytes(24).toString("base64url")}`;
  const ingestPrefixA = ingestSecretA.slice(0, 16);
  const ingestKeyA = randomUUID();
  const world: HostileWorld = {
    tenantA,
    tenantB,
    userA,
    userB,
    projectA,
    projectB,
    assetA,
    assetB,
    scanA,
    scanB,
    findingA,
    findingB,
    fpA,
    fpB,
    ingestKeyA,
    ingestPrefixA,
    ingestSecretA,
    ingestLive: false,
  };

  try {
  await owner.tenant.create({
    data: { id: tenantA, name: `${marker}-a`, slug: `${marker}-a`.slice(0, 63), status: "active" },
  });
  await owner.tenant.create({
    data: { id: tenantB, name: `${marker}-b`, slug: `${marker}-b`.slice(0, 63), status: "active" },
  });
  await owner.project.create({ data: { id: projectA, tenantId: tenantA, name: `${marker}-a`, status: "active" } });
  await owner.project.create({ data: { id: projectB, tenantId: tenantB, name: `${marker}-b`, status: "active" } });
  await owner.asset.create({
    data: {
      id: assetA,
      tenantId: tenantA,
      projectId: projectA,
      name: `${marker}-a`,
      type: "web_app",
      config: { baseUrl: "https://a.example.com" },
    },
  });
  await owner.asset.create({
    data: {
      id: assetB,
      tenantId: tenantB,
      projectId: projectB,
      name: `${marker}-b`,
      type: "web_app",
      config: { baseUrl: "https://b.example.com" },
    },
  });
  await owner.scan.create({
    data: {
      id: scanA,
      tenantId: tenantA,
      projectId: projectA,
      assetId: assetA,
      engine: "traditional",
      status: "completed",
    },
  });
  await owner.scan.create({
    data: {
      id: scanB,
      tenantId: tenantB,
      projectId: projectB,
      assetId: assetB,
      engine: "traditional",
      status: "completed",
    },
  });
  await owner.finding.create({
    data: findingRow({
      id: findingA,
      tenantId: tenantA,
      projectId: projectA,
      assetId: assetA,
      scanId: scanA,
      fingerprint: fpA,
      title: "tenant-a finding",
    }),
  });
  await owner.finding.create({
    data: findingRow({
      id: findingB,
      tenantId: tenantB,
      projectId: projectB,
      assetId: assetB,
      scanId: scanB,
      fingerprint: fpB,
      title: "tenant-b finding",
    }),
  });
  await owner.auditEvent.create({
    data: {
      tenantId: tenantA,
      action: "finding.status_changed",
      entityType: "finding",
      entityId: findingA,
      metadata: { tenantMarker: tenantA },
    },
  });
  await owner.auditEvent.create({
    data: {
      tenantId: tenantB,
      action: "finding.status_changed",
      entityType: "finding",
      entityId: findingB,
      metadata: { tenantMarker: tenantB },
    },
  });
    const ingestLive = await hasRelation(owner, "ingest_keys");
    if (ingestLive) {
      await owner.ingestKey.create({
        data: {
          id: ingestKeyA,
          tenantId: tenantA,
          name: "adv-a",
          keyPrefix: ingestPrefixA,
          secretHash: encryptSecret(ingestSecretA, ADVERSARY_PEPPER),
          createdBy: userA,
        },
      });
    }
    world.ingestLive = ingestLive;
    return world;
  } catch (error) {
    await cleanupHostileTenants(owner, world);
    throw error;
  }
}

export async function cleanupHostileTenants(
  owner: PrismaClient,
  ids: Pick<HostileWorld, "tenantA" | "tenantB">,
): Promise<void> {
  for (const tenantId of [ids.tenantA, ids.tenantB]) {
    await owner.finding.deleteMany({ where: { tenantId } }).catch(() => undefined);
    await owner.ingestKey.deleteMany({ where: { tenantId } }).catch(() => undefined);
    await owner.auditEvent.deleteMany({ where: { tenantId } }).catch(() => undefined);
    await owner.scan.deleteMany({ where: { tenantId } }).catch(() => undefined);
    await owner.asset.deleteMany({ where: { tenantId } }).catch(() => undefined);
    await owner.project.deleteMany({ where: { tenantId } }).catch(() => undefined);
    await owner.tenant.deleteMany({ where: { id: tenantId } }).catch(() => undefined);
  }
}
