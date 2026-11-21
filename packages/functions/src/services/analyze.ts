import type { SQSBatchResponse, SQSEvent } from "aws-lambda";
import {
  DEFAULT_ANALYSIS, deriveSeverity, diffFindings, extractAffectedRanges, fixedVersionFor, groupAliases, hasVersion,
  normalizePurl, SCORING_VERSION, SEVERITY_LEVELS,
} from "@sbom-tracker/core";
import type { OsvClient } from "@sbom-tracker/core";
import type { Finding, Project, TrackerRepository, Vulnerability } from "../repository.js";
import { formatFindingsNotification } from "./notification.js";
import { processBatch } from "./queue.js";

interface Dependencies {
  repository: TrackerRepository;
  osv: OsvClient;
  notify: (subject: string, message: string) => Promise<void>;
  webUrl?: string;
  now: () => Date;
  id: () => string;
}

interface PendingNotification {
  finding: Finding;
  token: string;
  messageIds: Set<string>;
}

function notificationKey({ projectId, purl, vulnId }: Pick<Finding, "projectId" | "purl" | "vulnId">) {
  return JSON.stringify([projectId, purl, vulnId]);
}

function compareScores(a: Vulnerability, b: Vulnerability): number {
  return (b.cvssScore ?? -1) - (a.cvssScore ?? -1) ||
    SEVERITY_LEVELS.indexOf(a.severity) - SEVERITY_LEVELS.indexOf(b.severity);
}

function readPurls(body: string): string[] {
  const message: { purls?: unknown } | null = JSON.parse(body);
  if (!Array.isArray(message?.purls) || message.purls.length > 1000) {
    throw new Error("Expected an analyze message with up to 1000 purls");
  }
  const purls = new Set<string>();
  for (const value of message.purls) {
    const purl = typeof value === "string" ? normalizePurl(value) : null;
    if (!purl) throw new Error("Invalid purl in analyze message");
    if (hasVersion(purl)) purls.add(purl);
  }
  return [...purls];
}

export async function analyze(
  event: SQSEvent, { repository, osv, notify, now, id, webUrl }: Dependencies,
): Promise<SQSBatchResponse> {
  const pending = new Map<string, PendingNotification>();
  const vulnerabilities = new Map<string, Vulnerability>();

  async function getVulnerability(vulnId: string, timestamp: string) {
    let vulnerability = vulnerabilities.get(vulnId) ?? await repository.getVulnerability(vulnId);
    if (!vulnerability || vulnerability.scoringVersion < SCORING_VERSION) {
      const details = await osv.getVulnerability(vulnId);
      const { level, ...cvss } = deriveSeverity(details);
      vulnerability = {
        id: vulnId, modified: details.modified, published: details.published, summary: details.summary, aliases: details.aliases ?? [],
        severity: level, ...cvss, scoringVersion: SCORING_VERSION, references: details.references ?? [], fetchedAt: timestamp,
        affectedRanges: extractAffectedRanges(details.affected),
        canonicalId: vulnerability?.canonicalId,
        groupedAliases: vulnerability?.groupedAliases,
      };
      if (!await repository.cacheVulnerability(vulnerability)) {
        vulnerability = await repository.getVulnerability(vulnId);
        if (!vulnerability || vulnerability.scoringVersion < SCORING_VERSION) {
          throw new Error(`Could not refresh cached vulnerability ${vulnId}`);
        }
      }
    }
    vulnerabilities.set(vulnId, vulnerability);
    return vulnerability;
  }

  const failures = await processBatch(event, async ({ body, messageId }) => {
    function rememberNotification(finding: Finding) {
      const key = notificationKey(finding);
      if (finding.analysis.suppressed) {
        pending.delete(key);
        return;
      }
      const token = finding.pendingNotification;
      if (!token) return;
      const messageIds = pending.get(key)?.messageIds ?? new Set<string>();
      messageIds.add(messageId);
      pending.set(key, { token, finding, messageIds });
    }

    const purls = readPurls(body);
    if (!purls.length) return;
    const currentByPurl = await osv.queryBatch(purls);
    const timestamp = now().toISOString();

    for (const purl of purls) {
      const records = new Map<string, Vulnerability>();
      for (const vulnId of new Set(currentByPurl.get(purl))) {
        records.set(vulnId, await getVulnerability(vulnId, timestamp));
      }
      const groups = groupAliases([...records.values()]);
      const nonCanonical = new Set<string>();
      const current = [];
      for (const { canonicalId, memberIds, aliases } of groups) {
        const members = memberIds.map((memberId) => records.get(memberId)!);
        const canonical = records.get(canonicalId)!;
        const { severity, cvssScore } = canonical.severity === "UNKNOWN"
          ? [...members].sort(compareScores)[0]! : canonical;
        const summary = members.find((member) => member.summary)?.summary;
        let fixedVersion: string | undefined;
        for (const member of members) {
          fixedVersion = fixedVersionFor(member.affectedRanges, purl);
          if (fixedVersion !== undefined) break;
        }
        current.push({ purl, vulnId: canonicalId, severity, cvssScore, summary, aliases, fixedVersion });
        // Keep searchable aliases separate from the raw OSV links used to group each purl.
        const knownAliases = new Set([...canonical.aliases, ...(canonical.groupedAliases ?? [])]);
        const missingAliases = aliases.filter((alias) => !knownAliases.has(alias));
        if (missingAliases.length) {
          await repository.addVulnerabilityAliases(canonicalId, missingAliases);
          vulnerabilities.set(canonicalId, { ...canonical, groupedAliases: [...(canonical.groupedAliases ?? []), ...missingAliases] });
        }
        for (const member of members.slice(1)) {
          nonCanonical.add(member.id);
          if (member.canonicalId !== canonicalId) {
            await repository.markVulnerabilityAlias(member.id, canonicalId);
            vulnerabilities.set(member.id, { ...member, canonicalId });
          }
        }
      }
      const detailsById = new Map(current.map((item) => [item.vulnId, item]));

      for (const projectId of await repository.projectsForPurl(purl)) {
        await repository.finishAliasMerges(projectId, purl);
        const previous = await repository.findingsForPurl(projectId, purl);
        const previousById = new Map(previous.map((finding) => [finding.vulnId, finding]));
        const merges = new Map<string, Finding[]>();
        for (const { canonicalId, memberIds } of groups) {
          const superseded = memberIds.slice(1).flatMap((memberId) => previousById.get(memberId) ?? []);
          if (superseded.length) merges.set(canonicalId, superseded);
        }
        for (const vulnId of nonCanonical) pending.delete(notificationKey({ projectId, purl, vulnId }));
        for (const finding of previous) {
          if (merges.has(finding.vulnId)) pending.delete(notificationKey(finding));
          else if (!nonCanonical.has(finding.vulnId)) rememberNotification(finding);
        }
        const { added, resolved, unchanged } = diffFindings(
          previous.filter((f) => f.state === "open" && !nonCanonical.has(f.vulnId)), current,
        );

        for (const { vulnId } of unchanged) {
          const finding = previousById.get(vulnId)!;
          const { severity, cvssScore, summary, aliases, fixedVersion } = detailsById.get(vulnId)!;
          const fixedVersionChanged = finding.fixedVersion !== fixedVersion;
          if (fixedVersionChanged || finding.severity !== severity || finding.cvssScore !== cvssScore || finding.summary !== summary ||
              finding.aliases.length !== aliases.length || finding.aliases.some((alias, index) => alias !== aliases[index])) {
            await repository.updateFindingDetails(finding, { severity, cvssScore, summary, aliases, fixedVersion });
            if (fixedVersionChanged && !merges.has(vulnId)) rememberNotification({ ...finding, fixedVersion });
          }
        }

        for (const { vulnId } of added) {
          const prior = previousById.get(vulnId);
          const details = detailsById.get(vulnId)!;
          const analysis = prior?.analysis ?? DEFAULT_ANALYSIS;
          const finding: Finding = {
            ...details, projectId, state: "open", firstSeenAt: prior?.firstSeenAt ?? timestamp,
            updatedAt: timestamp, analysis, pendingNotification: analysis.suppressed ? undefined : id(),
          };
          if (await repository.openFinding(finding, prior)) {
            if (!merges.has(vulnId)) rememberNotification(finding);
          } else if (prior) {
            const latest = await repository.getFinding(projectId, finding);
            if (latest?.analysis.suppressed) rememberNotification(latest);
            if (latest?.state === "resolved" && latest.analysis.suppressed !== analysis.suppressed) {
              throw new Error("Finding suppression changed during reopen");
            }
          }
        }
        for (const { vulnId } of resolved) {
          const finding = previousById.get(vulnId)!;
          if (!await repository.setFindingState(finding, "resolved", timestamp)) {
            const latest = await repository.getFinding(projectId, finding);
            if (latest?.analysis.suppressed) rememberNotification(latest);
            if (latest?.state === "open") throw new Error("Finding changed during analysis");
          }
        }
        for (const [vulnId, superseded] of merges) {
          const key = { purl, vulnId };
          for (const old of superseded) {
            const canonical = await repository.getFinding(projectId, key);
            if (!canonical || !await repository.supersedeFinding(old, canonical, timestamp)) {
              throw new Error("Finding changed during alias merge");
            }
          }
          const canonical = await repository.getFinding(projectId, key);
          if (canonical) rememberNotification(canonical);
        }
      }
      await repository.markPackageChecked(purl, timestamp);
    }
  });

  const failedIds = new Set(failures.map(({ itemIdentifier }) => itemIdentifier));
  const notifications = [...pending.values()];
  if (notifications.length) {
    let published = false;
    try {
      const findings = notifications.map(({ finding }) => finding);
      const projectIds = new Set(findings.map(({ projectId }) => projectId));
      const projects = new Map<string, Project>();
      await Promise.all([...projectIds].map(async (projectId) => {
        try {
          const project = await repository.getProject(projectId);
          if (project) projects.set(projectId, project);
        } catch (error) {
          console.error("Could not load project for notification", projectId, error);
        }
      }));
      const { subject, body } = formatFindingsNotification(findings, projects, webUrl);
      await notify(subject, body);
      published = true;
    } catch (error) {
      console.error("SNS publish failed", error);
    }
    for (const { finding, token, messageIds } of notifications) {
      if (published) {
        try {
          await repository.clearFindingNotification(finding, token);
          continue;
        } catch (error) {
          console.error("Could not clear finding notification", error);
        }
      }
      for (const messageId of messageIds) failedIds.add(messageId);
    }
  }
  return { batchItemFailures: [...failedIds].map((itemIdentifier) => ({ itemIdentifier })) };
}
