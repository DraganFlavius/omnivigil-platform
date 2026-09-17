import type { Prisma } from "@prisma/client";

export interface FindingListFilters {
  projectId?: string;
  assetId?: string;
  scanId?: string;
  severity?: Prisma.FindingWhereInput["severity"];
  status?: Prisma.FindingWhereInput["status"];
  confidenceMin?: number;
  falsePositiveMax?: number;
}

export function buildFindingWhere(
  tenantId: string,
  filters: FindingListFilters,
): Prisma.FindingWhereInput {
  return {
    tenantId,
    ...(filters.projectId ? { projectId: filters.projectId } : {}),
    ...(filters.assetId ? { assetId: filters.assetId } : {}),
    ...(filters.scanId ? { scanId: filters.scanId } : {}),
    ...(filters.severity ? { severity: filters.severity } : {}),
    ...(filters.status ? { status: filters.status } : {}),
    ...(filters.confidenceMin !== undefined
      ? { confidence: { gte: filters.confidenceMin } }
      : {}),
    ...(filters.falsePositiveMax !== undefined
      ? { falsePositiveProbability: { lte: filters.falsePositiveMax } }
      : {}),
  };
}
