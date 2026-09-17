export function tenantHome(tenantId: string): string {
  return `/t/${tenantId}`;
}

export function projectPath(tenantId: string, projectId: string): string {
  return `/t/${tenantId}/p/${projectId}`;
}

export function scanPath(tenantId: string, projectId: string, scanId: string): string {
  return `/t/${tenantId}/p/${projectId}/scans/${scanId}`;
}

export function findingPath(
  tenantId: string,
  projectId: string,
  scanId: string,
  findingId: string,
): string {
  return `${scanPath(tenantId, projectId, scanId)}/findings/${findingId}`;
}

export function scanExportPath(
  tenantId: string,
  projectId: string,
  scanId: string,
  format: "sarif" | "markdown" | "pdf" | "json" | "csv",
): string {
  return `${scanPath(tenantId, projectId, scanId)}/export?format=${format}`;
}

export function tenantFindingsPath(tenantId: string): string {
  return `/t/${tenantId}/findings`;
}

export function tenantReportsPath(tenantId: string): string {
  return `/t/${tenantId}/reports`;
}

export function tenantCompliancePath(tenantId: string): string {
  return `/t/${tenantId}/compliance`;
}
