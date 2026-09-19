import { AppError, type TenantStatus } from "@omnivigil/core";

type TenantActiveCheck = { status: TenantStatus; deletedAt?: Date | null };

/** Reject non-active tenants with a stable 403 code for login and session reuse. */
export function assertTenantActive(
  tenant: TenantActiveCheck | null,
): asserts tenant is TenantActiveCheck & { status: "active" } {
  if (!tenant || tenant.deletedAt) {
    throw new AppError("not_found", "tenant not found");
  }
  if (tenant.status !== "active") {
    throw new AppError("tenant_disabled", "tenant_disabled");
  }
}
