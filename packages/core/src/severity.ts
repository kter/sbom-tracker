import { cvss3BaseScore, cvssSeverity } from "./cvss.js";
import { cvss4BaseScore } from "./cvss4.js";
import type { OsvVulnerability } from "./types.js";

// Bump when scoring changes. Cache entries without a version used v3-only scoring (version 1).
export const SCORING_VERSION = 2;

export const SEVERITY_LEVELS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] as const;
export type SeverityLevel = typeof SEVERITY_LEVELS[number];

export function isSeverityLevel(value: unknown): value is SeverityLevel {
  return SEVERITY_LEVELS.some((level) => level === value);
}

export function deriveSeverity(vuln: OsvVulnerability): {
  level: SeverityLevel;
  cvssVectors: string[];
  cvssScore?: number;
  cvssV3Score?: number;
  cvssV4Score?: number;
} {
  const severity = vuln.database_specific?.severity;
  const cvssVectors = vuln.severity?.map(({ score }) => score) ?? [];
  let cvssV3Score: number | undefined;
  let cvssV4Score: number | undefined;
  for (const { type, score } of vuln.severity ?? []) {
    if (type === "CVSS_V3" || score.startsWith("CVSS:3.")) {
      const baseScore = cvss3BaseScore(score);
      if (baseScore !== null) cvssV3Score = Math.max(cvssV3Score ?? 0, baseScore);
    }
    if (type === "CVSS_V4" || score.startsWith("CVSS:4.0/")) {
      const baseScore = cvss4BaseScore(score);
      if (baseScore !== null) cvssV4Score = Math.max(cvssV4Score ?? 0, baseScore);
    }
  }
  const cvssScore = cvssV4Score ?? cvssV3Score;

  let level: SeverityLevel = "UNKNOWN";
  if (isSeverityLevel(severity)) level = severity;
  else if (severity === "MODERATE") level = "MEDIUM";
  else if (severity === undefined && cvssScore !== undefined) level = cvssSeverity(cvssScore);
  return {
    level, cvssVectors,
    ...(cvssScore !== undefined ? { cvssScore } : {}),
    ...(cvssV3Score !== undefined ? { cvssV3Score } : {}),
    ...(cvssV4Score !== undefined ? { cvssV4Score } : {}),
  };
}
