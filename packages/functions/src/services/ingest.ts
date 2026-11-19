import { isDeepStrictEqual } from "node:util";
import type { S3Event, SQSBatchResponse, SQSEvent } from "aws-lambda";
import { parseCycloneDxJson, SbomParseError } from "@sbom-tracker/core";
import type { ParsedBom } from "@sbom-tracker/core";
import { allItems } from "../repository.js";
import type { ProjectComponent, TrackerRepository } from "../repository.js";
import { dispatchPurls, processBatch } from "./queue.js";
import type { QueueSender } from "./queue.js";

interface Dependencies {
  repository: TrackerRepository;
  readSbom: (key: string, versionId?: string) => Promise<string>;
  send: QueueSender;
  now: () => Date;
  id: () => string;
  leaseDeadline: number;
}

function decodeKey(encodedKey: string): string | undefined {
  try {
    return decodeURIComponent(encodedKey.replaceAll("+", " "));
  } catch {
    return undefined;
  }
}

async function replaceComponents(
  repository: TrackerRepository, projectId: string, bom: ParsedBom, processedAt: string,
) {
  const previous = new Map<string, ProjectComponent>();
  for await (const component of allItems((page) => repository.listComponents(projectId, page))) {
    previous.set(component.key, component);
  }

  const current = new Map<string, ProjectComponent>();
  const purls = new Set<string>();
  for (const { bomRef, ...component } of bom.components) {
    const key = component.purl ?? `NOPURL#${component.group ?? ""}/${component.name}@${component.version ?? ""}`;
    if (component.purl) purls.add(component.purl);
    current.set(key, { ...component, key });
  }

  const upserts = [...current.values()].filter((item) => !isDeepStrictEqual(item, previous.get(item.key)));
  const deletes = [...previous.keys()].filter((key) => !current.has(key));
  await repository.writeComponents(projectId, upserts, deletes);

  // Read findings even after a retry has already removed their components.
  for await (const finding of allItems((page) => repository.listFindings(projectId, "all", page))) {
    if (finding.state === "resolved" || purls.has(finding.purl)) continue;
    if (!await repository.setFindingState(finding, "resolved", processedAt)) {
      const latestFinding = await repository.getFinding(projectId, finding);
      if (latestFinding && latestFinding.state !== "resolved") throw new Error("Finding changed during SBOM ingest");
    }
  }
  for (const purl of purls) await repository.ensurePackage(purl);
  return { purls, componentCount: current.size };
}

export async function ingest(
  event: SQSEvent, { repository, readSbom, send, now, id, leaseDeadline }: Dependencies,
): Promise<SQSBatchResponse> {
  const batchItemFailures = await processBatch(event, async ({ body }) => {
    const notification: (Partial<S3Event> & { Event?: string }) | null = JSON.parse(body);
    if (notification?.Event === "s3:TestEvent") return;
    if (!Array.isArray(notification?.Records)) throw new Error("Invalid S3 event notification");

    for (const record of notification.Records) {
      const object = record?.s3?.object;
      const key = typeof object?.key === "string" ? decodeKey(object.key) : undefined;
      const projectId = key && /^sboms\/([^/]+)\/[^/]+\.json$/.exec(key)?.[1];
      if (!key || !projectId) {
        console.warn("Skipping S3 object with an invalid SBOM key");
        continue;
      }
      const project = await repository.getProject(projectId);
      if (!project) {
        console.warn("Skipping SBOM for a missing project", projectId);
        continue;
      }
      const uploadedAt = record.eventTime ? Date.parse(record.eventTime) : NaN;
      const timestamp = Number.isFinite(uploadedAt) ? new Date(uploadedAt).toISOString() : now().toISOString();
      if (project.lastBomAt && project.lastBomAt > timestamp) {
        console.info("Skipping an older SBOM", key);
        continue;
      }

      const contents = await readSbom(key, object?.versionId ?? undefined);
      let bom;
      try {
        bom = parseCycloneDxJson(contents);
      } catch (error) {
        if (!(error instanceof SbomParseError)) throw error;
        console.warn("Skipping invalid SBOM", key, error.message);
        continue;
      }

      const token = id();
      const processedAt = now().toISOString();
      const expiresAt = new Date(leaseDeadline).toISOString();
      if (!await repository.acquireIngestLease(projectId, timestamp, token, processedAt, expiresAt)) {
        const latest = await repository.getProject(projectId);
        if (!latest || (latest.lastBomAt && latest.lastBomAt > timestamp)) continue;
        throw new Error("Project is already ingesting an SBOM");
      }

      let purls: Set<string>;
      try {
        const result = await replaceComponents(repository, projectId, bom, processedAt);
        if (!await repository.updateProjectBom(projectId, timestamp, result.componentCount, token)) continue;
        purls = result.purls;
      } finally {
        await repository.releaseIngestLease(projectId, token);
      }
      await dispatchPurls(purls, send);
    }
  });
  return { batchItemFailures };
}
