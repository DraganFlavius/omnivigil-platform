import type { AlertChannel, Severity } from "../enums.js";
import type { AuditFields, TenantScoped } from "./common.js";

export interface NotificationChannel extends AuditFields, TenantScoped {
  id: string;
  name: string;
  channel: AlertChannel;
  targetUrl: string;
  enabled: boolean;
}

export interface Alert extends TenantScoped {
  id: string;
  channelId: string | null;
  channel: AlertChannel;
  title: string;
  body: string;
  severity: Severity;
  delivered: boolean;
  errorMessage: string | null;
  createdAt: Date;
}
