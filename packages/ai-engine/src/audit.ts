import { ETHICAL_CONSTRAINTS } from "@omnivigil/core";
import type { AgentAuditEvent } from "./types.js";

export type AuditSink = (event: AgentAuditEvent) => void;

export function emitAudit(sink: AuditSink | undefined, event: AgentAuditEvent): void {
  sink?.(event);
  if (process.env.OMNIVIGIL_AI_AUDIT_LOG === "true") {
    const payload = {
      ...event,
      ethical: ETHICAL_CONSTRAINTS,
      kind: "omnivigil.ai.audit",
    };
    console.info(JSON.stringify(payload));
  }
}
