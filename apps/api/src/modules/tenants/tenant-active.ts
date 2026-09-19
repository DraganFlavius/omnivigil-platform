import { AppError, type TenantStatus } from "@omnivigil/core";

export const TENANT_EXPORT_GRACE_MS = 7 * 24 * 60 * 60 * 1000;

type TenantGate = {
  status: TenantStatus;
  deletedAt?: Date | null;
  suspendedAt?: Date | null;
};

/** Login + session: active, or suspended within the 7-day owner export grace. */
export function assertTenantAccessible(
  tenant: TenantGate | null,
  now = new Date(),
): asserts tenant is TenantGate {
  if (!tenant || tenant.deletedAt) {
    throw new AppError("not_found", "tenant not found");
  }
  if (tenant.status === "active") return;
  if (tenant.status === "suspended" && isWithinExportGrace(tenant, now)) return;
  throw new AppError("tenant_disabled", "tenant_disabled");
}

/** Scans / import-github / ingest: only fully active tenants. */
export function assertTenantCanScan(tenant: TenantGate | null, now = new Date()): void {
  assertTenantAccessible(tenant, now);
  if (tenant!.status !== "active") {
    throw new AppError("tenant_disabled", "tenant_disabled");
  }
}

export function isWithinExportGrace(tenant: Pick<TenantGate, "status" | "suspendedAt">, now = new Date()): boolean {
  if (tenant.status !== "suspended") return false;
  const at = tenant.suspendedAt;
  if (!at) return false;
  return now.getTime() - at.getTime() <= TENANT_EXPORT_GRACE_MS;
}

export function exportGraceExpiresAt(suspendedAt: Date): Date {
  return new Date(suspendedAt.getTime() + TENANT_EXPORT_GRACE_MS);
}

/** @deprecated Prefer assertTenantAccessible. */
export function assertTenantActive(
  tenant: TenantGate | null,
  now = new Date(),
): void {
  assertTenantAccessible(tenant, now);
}
