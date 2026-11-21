import type { SQSBatchResponse, SQSEvent } from "aws-lambda";
import { DEFAULT_ANALYSIS, deriveSeverity, diffFindings, hasVersion, normalizePurl, SCORING_VERSION } from "@sbom-tracker/core";
import type { OsvClient } from "@sbom-tracker/core";
import type { Finding, TrackerRepository, Vulnerability } from "../repository.js";
import { processBatch } from "./queue.js";

interface Dependencies {
  repository: TrackerRepository;
  osv: OsvClient;
  notify: (subject: string, message: string) => Promise<void>;
  now: () => Date;
  id: () => string;
}

interface PendingNotification {
  finding: Finding;
  token: string;
  messageIds: Set<string>;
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

function notificationBody(pending: PendingNotification[]) {
  const lines = pending.slice(0, 50).map(({ finding: { projectId, purl, vulnId, severity } }) =>
    `${projectId} ${purl} ${vulnId} ${severity}`.replace(/[\r\n]/g, " "),
  );
  if (pending.length > 50) lines.push(`...and ${pending.length - 50} more`);
  return lines.join("\n");
}

export async function analyze(
  event: SQSEvent, { repository, osv, notify, now, id }: Dependencies,
): Promise<SQSBatchResponse> {
  const pending = new Map<string, PendingNotification>();
  const vulnerabilities = new Map<string, Vulnerability>();

  async function getVulnerability(vulnId: string, timestamp: string) {
    let vulnerability = vulnerabilities.get(vulnId) ?? await repository.getVulnerability(vulnId);
    if (!vulnerability || vulnerability.scoringVersion < SCORING_VERSION) {
      // The cache stores the derived level, so refetch to recover GHSA's source severity.
      const details = await osv.getVulnerability(vulnId);
      const { level, ...cvss } = deriveSeverity(details);
      vulnerability = {
        id: vulnId, modified: details.modified, published: details.published, summary: details.summary, aliases: details.aliases ?? [],
        severity: level, ...cvss, scoringVersion: SCORING_VERSION, references: details.references ?? [], fetchedAt: timestamp,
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
      const key = JSON.stringify([finding.projectId, finding.purl, finding.vulnId]);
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
      const current = [];
      for (const vulnId of new Set(currentByPurl.get(purl))) {
        const vulnerability = await getVulnerability(vulnId, timestamp);
        current.push({ purl, vulnId, severity: vulnerability.severity, cvssScore: vulnerability.cvssScore, summary: vulnerability.summary });
      }
      const detailsById = new Map(current.map((item) => [item.vulnId, item]));

      for (const projectId of await repository.projectsForPurl(purl)) {
        const previous = await repository.findingsForPurl(projectId, purl);
        const previousById = new Map(previous.map((finding) => [finding.vulnId, finding]));
        for (const finding of previous) rememberNotification(finding);
        const { added, resolved, unchanged } = diffFindings(previous.filter((f) => f.state === "open"), current);

        for (const { vulnId } of unchanged) {
          const finding = previousById.get(vulnId)!;
          const { severity, cvssScore } = detailsById.get(vulnId)!;
          if (finding.severity !== severity || finding.cvssScore !== cvssScore) {
            await repository.updateFindingSeverity(finding, { severity, cvssScore });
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
            rememberNotification(finding);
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
      }
      await repository.markPackageChecked(purl, timestamp);
    }
  });

  const failedIds = new Set(failures.map(({ itemIdentifier }) => itemIdentifier));
  const notifications = [...pending.values()];
  if (notifications.length) {
    let published = false;
    try {
      await notify(`SBOM Tracker: ${notifications.length} newly opened findings`, notificationBody(notifications));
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
