import type { DestinationEvent, DestinationType } from "../enums.js";
import type { TenantScoped } from "./common.js";

/** Owner-configured delivery target. Findings leave the tenant only toward these URLs. */
export interface TenantDestination extends TenantScoped {
  id: string;
  type: DestinationType;
  url: string;
  keyPrefix: string;
  events: DestinationEvent[];
  createdBy: string;
  createdAt: Date;
  disabledAt: Date | null;
}
