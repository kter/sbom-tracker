import { cvss3BaseScore, cvssSeverity } from "./cvss.js";
import type { OsvVulnerability } from "./types.js";

export const SEVERITY_LEVELS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] as const;
export type SeverityLevel = typeof SEVERITY_LEVELS[number];

export function isSeverityLevel(value: unknown): value is SeverityLevel {
  return SEVERITY_LEVELS.some((level) => level === value);
}

export function deriveSeverity(vuln: OsvVulnerability): {
  level: SeverityLevel;
  cvssVectors: string[];
  cvssScore?: number;
} {
  const severity = vuln.database_specific?.severity;
  const cvssVectors = vuln.severity?.map(({ score }) => score) ?? [];
  let cvssScore: number | undefined;
  for (const { type, score } of vuln.severity ?? []) {
    if (type !== "CVSS_V3" && !score.startsWith("CVSS:3.")) continue;
    const baseScore = cvss3BaseScore(score);
    if (baseScore !== null && (cvssScore === undefined || baseScore > cvssScore)) cvssScore = baseScore;
  }

  let level: SeverityLevel = "UNKNOWN";
  if (isSeverityLevel(severity)) level = severity;
  else if (severity === "MODERATE") level = "MEDIUM";
  else if (severity === undefined && cvssScore !== undefined) level = cvssSeverity(cvssScore);
  return { level, cvssVectors, ...(cvssScore !== undefined ? { cvssScore } : {}) };
}
