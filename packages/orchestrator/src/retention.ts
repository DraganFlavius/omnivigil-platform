export function shouldPurge(createdAt: Date, retentionDays: number, now = new Date()): boolean {
  const cutoff = now.getTime() - retentionDays * 24 * 60 * 60 * 1000;
  return createdAt.getTime() < cutoff;
}

export interface RetentionPlan {
  findings: number;
  scans: number;
  reports: number;
  /** Audit events are never purged. */
  retainAudit: true;
}
