/** Shared audit columns. Every persisted entity carries these except pure join tables. */
export interface AuditFields {
  createdAt: Date;
  updatedAt: Date;
  createdBy: string | null;
  updatedBy: string | null;
}

/** Tenant isolation key. Required on every tenant-scoped record. */
export interface TenantScoped {
  tenantId: string;
}

export interface SoftDeletable {
  deletedAt: Date | null;
}
