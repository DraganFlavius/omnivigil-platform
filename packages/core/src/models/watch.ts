import type { WatchCadence } from "../enums.js";
import type { TenantScoped } from "./common.js";

/** Owner-configured recurring scan. Worker enqueues; findings still leave via destinations only. */
export interface Watch extends TenantScoped {
  id: string;
  projectId: string;
  assetId: string | null;
  cadence: WatchCadence;
  nextRunAt: Date;
  lastScanId: string | null;
  lastStatus: string | null;
  createdBy: string;
  createdAt: Date;
  disabledAt: Date | null;
}
