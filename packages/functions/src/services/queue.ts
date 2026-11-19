import type { SQSBatchItemFailure, SQSEvent, SQSRecord } from "aws-lambda";
import { hasVersion } from "@sbom-tracker/core";

export type QueueSender = (purls: string[]) => Promise<void>;

const MAX_PURLS = 1000;
const MAX_MESSAGE_BYTES = 256 * 1024;

export async function dispatchPurls(purls: Iterable<string> | AsyncIterable<string>, send: QueueSender) {
  const envelopeBytes = '{"purls":[]}'.length;
  let batch: string[] = [];
  let bytes = envelopeBytes;
  let total = 0;
  for await (const purl of purls) {
    if (!hasVersion(purl)) continue;
    const entryBytes = Buffer.byteLength(JSON.stringify(purl)) + 1; // Include a comma.
    if (batch.length === MAX_PURLS || (batch.length && bytes + entryBytes > MAX_MESSAGE_BYTES)) {
      await send(batch);
      batch = [];
      bytes = envelopeBytes;
    }
    batch.push(purl);
    bytes += entryBytes;
    total++;
  }
  if (batch.length) await send(batch);
  return total;
}

export async function processBatch(
  event: SQSEvent,
  processRecord: (record: SQSRecord) => Promise<void>,
): Promise<SQSBatchItemFailure[]> {
  const failures: SQSBatchItemFailure[] = [];
  for (const record of event.Records) {
    try {
      await processRecord(record);
    } catch (error) {
      console.error("SQS record failed", record.messageId, error);
      failures.push({ itemIdentifier: record.messageId });
    }
  }
  return failures;
}
