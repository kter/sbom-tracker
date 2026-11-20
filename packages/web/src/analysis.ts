import type { Analysis } from "../../core/src/analysis";
import type { AnalysisUpdate } from "./api";

export function enumLabel(value: string) {
  if (value === "CAN_NOT_FIX") return "Cannot fix";
  const text = value.toLowerCase().replaceAll("_", " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function changedAnalysis(saved: Analysis, draft: Analysis, comment: string): AnalysisUpdate {
  const update: AnalysisUpdate = {};
  if (saved.state !== draft.state) update.analysisState = draft.state;
  if (saved.justification !== draft.justification) update.analysisJustification = draft.justification;
  if (saved.response !== draft.response) update.analysisResponse = draft.response;
  if ((saved.details ?? "") !== (draft.details ?? "")) update.analysisDetails = draft.details ?? "";
  if (saved.suppressed !== draft.suppressed) update.suppressed = draft.suppressed;
  if (comment) update.comment = comment;
  return update;
}
