import { detectAccessControl } from "./detectors/access-control.js";
import { detectDeFi, detectMisc } from "./detectors/defi.js";
import { detectReentrancy } from "./detectors/reentrancy.js";
import type { AnalysisContext, EngineFindingDraft } from "../types.js";

export const CUSTOM_DETECTORS = [
  detectReentrancy,
  detectAccessControl,
  detectDeFi,
  detectMisc,
] as const;

export function runCustomDetectors(ctx: AnalysisContext): EngineFindingDraft[] {
  return CUSTOM_DETECTORS.flatMap((detector) => detector(ctx));
}
