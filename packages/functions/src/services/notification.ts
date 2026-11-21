import { SEVERITY_LEVELS } from "@sbom-tracker/core";
import type { Finding } from "../repository.js";

const maxSubjectLength = 99;
const maxFindings = 50;

function countLabel(count: number, singular: string): string {
  return `${count} ${singular}${count === 1 ? "" : "s"}`;
}

function singleLine(value: string): string {
  return value.replace(/[\r\n\u0085\u2028\u2029]/g, " ");
}

function safeProjectName(value: string): string {
  return value.replace(/[\p{Cc}\p{Zl}\p{Zp}]+/gu, " ").replace(/[^\x20-\x7e]/g, "").trim();
}

function truncate(value: string, limit: number): string {
  if (value.length <= limit) return value;
  const characters = Array.from(value);
  return characters.length > limit ? `${characters.slice(0, limit - 3).join("")}...` : value;
}

function formatSubject(findings: Finding[], projectCount: number, projectName?: string): string {
  const breakdown = SEVERITY_LEVELS.flatMap((level) => {
    const count = findings.filter(({ severity }) => severity === level).length;
    return count ? [`${count} ${level.toLowerCase()}`] : [];
  });
  const prefix = `[SBOM Tracker] ${countLabel(findings.length, "new finding")} in `;
  const suffix = breakdown.length ? ` (${breakdown.join(", ")})` : "";
  const nameLimit = maxSubjectLength - prefix.length - suffix.length;
  if (projectName && (projectName.length <= nameLimit || nameLimit >= 3)) {
    return `${prefix}${truncate(projectName, nameLimit)}${suffix}`;
  }

  const projects = countLabel(projectCount, "project");
  const subject = `${prefix}${projects}${suffix}`;
  if (subject.length <= maxSubjectLength) return subject;

  // Large batches can exceed the limit even without a project name.
  const compactPrefix = `[SBOM Tracker] ${findings.length} new, ${projects} (`;
  return `${compactPrefix}${truncate(breakdown.join(","), maxSubjectLength - compactPrefix.length - 1)})`;
}

function compareFindings(a: Finding, b: Finding): number {
  return SEVERITY_LEVELS.indexOf(a.severity) - SEVERITY_LEVELS.indexOf(b.severity) ||
    (b.cvssScore ?? -1) - (a.cvssScore ?? -1) || a.vulnId.localeCompare(b.vulnId);
}

export function formatFindingsNotification(
  findings: Finding[], projects: ReadonlyMap<string, { name: string; version?: string }>, webUrl?: string,
): { subject: string; body: string } {
  const byProject = new Map<string, Finding[]>();
  for (const finding of findings) {
    const items = byProject.get(finding.projectId);
    if (items) items.push(finding);
    else byProject.set(finding.projectId, [finding]);
  }
  const groups = [...byProject].map(([id, items]) => {
    const project = projects.get(id);
    return {
      id, items, name: safeProjectName(project?.name ?? "") || safeProjectName(id),
      version: singleLine(project?.version ?? "").trim(),
    };
  }).sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));

  const subject = formatSubject(findings, groups.length, groups.length === 1 ? groups[0]?.name : undefined);
  const lines = [`${countLabel(findings.length, "new finding")} in ${countLabel(groups.length, "project")}.`];
  const baseUrl = webUrl && singleLine(webUrl);
  let remaining = maxFindings;
  for (const { id, name, version, items } of groups) {
    lines.push("", `${name}${version ? ` (version ${version})` : ""} - ${countLabel(items.length, "finding")}`);
    if (baseUrl) lines.push(`${baseUrl}/projects/${encodeURIComponent(id)}`);
    if (!remaining) continue;

    for (const finding of items.sort(compareFindings).slice(0, remaining)) {
      const { severity, cvssScore, vulnId, purl, aliases, summary, firstSeenAt, updatedAt } = finding;
      const score = cvssScore?.toFixed(1) ?? "";
      const cves = aliases.filter((alias) => alias.startsWith("CVE-")).map(singleLine);
      const cveLabel = cves.length ? ` (${cves.join(", ")})` : "";
      const reopened = Date.parse(firstSeenAt) < Date.parse(updatedAt) ? "  [reopened]" : "";
      lines.push("", `  ${severity.padEnd(8)} ${score.padEnd(4)} ${singleLine(vulnId)}${cveLabel}${reopened}`, `    ${singleLine(purl)}`);
      const summaryLine = summary?.replace(/[\s\u0085]+/g, " ").trim();
      if (summaryLine) lines.push(`    ${truncate(summaryLine, 120)}`);
      if (baseUrl) lines.push(`    ${baseUrl}/vulns/${encodeURIComponent(vulnId)}`);
      remaining--;
    }
  }
  if (findings.length > maxFindings) {
    lines.push("", `...and ${findings.length - maxFindings} more findings. See the project pages above.`);
  }
  lines.push("", "Record analysis or suppress findings in the Audit view:");
  if (baseUrl) lines.push(`${baseUrl}/audit`);
  return { subject, body: lines.join("\n") };
}
