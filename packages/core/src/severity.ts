import type { OsvVulnerability } from "./types.js";

export type SeverityLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";

export function deriveSeverity(vuln: OsvVulnerability): {
  level: SeverityLevel;
  cvssVectors: string[];
} {
  const severity = vuln.database_specific?.severity;
  const cvssVectors = vuln.severity?.map(({ score }) => score) ?? [];
  switch (severity) {
    case "CRITICAL":
    case "HIGH":
    case "MEDIUM":
    case "LOW":
      return { level: severity, cvssVectors };
    case "MODERATE":
      return { level: "MEDIUM", cvssVectors };
    default:
      return { level: "UNKNOWN", cvssVectors };
  }
}
