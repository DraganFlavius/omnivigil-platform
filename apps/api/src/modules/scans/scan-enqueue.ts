import type { Prisma } from "@prisma/client";
import type { ScanEngine, ScanProfile, WorkflowTrigger } from "@omnivigil/core";

export async function insertQueuedScan(
  tx: Prisma.TransactionClient,
  opts: {
    tenantId: string;
    projectId: string;
    assetId: string | null;
    engine: ScanEngine;
    trigger: WorkflowTrigger;
    priorityWeight: number;
    profile?: ScanProfile;
    userId: string | null;
  },
) {
  const scan = await tx.scan.create({
    data: {
      tenantId: opts.tenantId,
      projectId: opts.projectId,
      assetId: opts.assetId,
      engine: opts.engine,
      trigger: opts.trigger,
      status: "queued",
      priorityWeight: opts.priorityWeight,
      profile: opts.profile ?? "standard",
      createdBy: opts.userId,
      updatedBy: opts.userId,
    },
  });
  await tx.auditEvent.create({
    data: {
      tenantId: opts.tenantId,
      actorUserId: opts.userId,
      action: "scan.create",
      entityType: "scan",
      entityId: scan.id,
      metadata: { engine: opts.engine, trigger: opts.trigger },
    },
  });
  return scan;
}
