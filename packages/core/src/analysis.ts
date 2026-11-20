export const ANALYSIS_STATES = ["NOT_SET", "IN_TRIAGE", "EXPLOITABLE", "FALSE_POSITIVE", "NOT_AFFECTED", "RESOLVED"] as const;
export const ANALYSIS_JUSTIFICATIONS = [
  "NOT_SET", "CODE_NOT_PRESENT", "CODE_NOT_REACHABLE", "REQUIRES_CONFIGURATION", "REQUIRES_DEPENDENCY",
  "REQUIRES_ENVIRONMENT", "PROTECTED_BY_COMPILER", "PROTECTED_AT_RUNTIME", "PROTECTED_AT_PERIMETER",
  "PROTECTED_BY_MITIGATING_CONTROL",
] as const;
export const ANALYSIS_RESPONSES = ["NOT_SET", "CAN_NOT_FIX", "WILL_NOT_FIX", "UPDATE", "ROLLBACK", "WORKAROUND_AVAILABLE"] as const;

export type AnalysisState = typeof ANALYSIS_STATES[number];
export type AnalysisJustification = typeof ANALYSIS_JUSTIFICATIONS[number];
export type AnalysisResponse = typeof ANALYSIS_RESPONSES[number];

export function isAnalysisState(value: unknown): value is AnalysisState {
  return ANALYSIS_STATES.some((state) => state === value);
}

export function isAnalysisJustification(value: unknown): value is AnalysisJustification {
  return ANALYSIS_JUSTIFICATIONS.some((justification) => justification === value);
}

export function isAnalysisResponse(value: unknown): value is AnalysisResponse {
  return ANALYSIS_RESPONSES.some((response) => response === value);
}

export interface Analysis {
  state: AnalysisState;
  justification: AnalysisJustification;
  response: AnalysisResponse;
  details?: string;
  suppressed: boolean;
}

export const DEFAULT_ANALYSIS: Readonly<Analysis> = {
  state: "NOT_SET", justification: "NOT_SET", response: "NOT_SET", suppressed: false,
};

export function analysisChangeComments(current: Analysis, updated: Analysis): string[] {
  const comments: string[] = [];
  if (current.state !== updated.state) comments.push(`Analysis: ${current.state} → ${updated.state}`);
  if (current.justification !== updated.justification) {
    comments.push(`Justification: ${current.justification} → ${updated.justification}`);
  }
  if (current.response !== updated.response) comments.push(`Vendor Response: ${current.response} → ${updated.response}`);
  if (current.details !== updated.details) comments.push(`Details: ${updated.details ?? "(None)"}`);
  if (current.suppressed !== updated.suppressed) comments.push(updated.suppressed ? "Suppressed" : "Unsuppressed");
  return comments;
}
