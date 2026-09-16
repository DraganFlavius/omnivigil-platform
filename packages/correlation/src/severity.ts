import type { Severity } from "@omnivigil/core";
import { SEVERITY_RANK } from "@omnivigil/core";

export function worseSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}
