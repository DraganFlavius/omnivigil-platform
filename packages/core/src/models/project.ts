import type { ProjectStatus } from "../enums.js";
import type { AuditFields, SoftDeletable, TenantScoped } from "./common.js";

export interface Project extends AuditFields, SoftDeletable, TenantScoped {
  id: string;
  name: string;
  description: string | null;
  status: ProjectStatus;
}
