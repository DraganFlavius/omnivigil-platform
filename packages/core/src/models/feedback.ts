import type { FeedbackDecision, FindingStatus } from "../enums.js";
import type { TenantScoped } from "./common.js";

/**
 * Owner-analyst triage event. Feeds confidence calibration and the ML
 * retraining dataset. Never stores exploit payloads.
 */
export interface FindingFeedback extends TenantScoped {
  id: string;
  findingId: string;
  actorUserId: string;
  decision: FeedbackDecision;
  note: string | null;
  previousStatus: FindingStatus;
  previousConfidence: number;
  previousFalsePositiveProbability: number;
  createdAt: Date;
}
