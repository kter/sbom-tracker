import { randomUUID } from "node:crypto";
import type { Context, SQSEvent } from "aws-lambda";
import { createQueueSender, createSbomReader } from "../adapters/aws.js";
import { createDynamoRepository } from "../adapters/dynamo-repository.js";
import { requiredEnv } from "../config.js";
import { ingest } from "../services/ingest.js";

const dependencies = {
  repository: createDynamoRepository(requiredEnv("TABLE_NAME")),
  readSbom: createSbomReader(requiredEnv("BUCKET_NAME")),
  send: createQueueSender(requiredEnv("ANALYZE_QUEUE_URL")),
  now: () => new Date(),
  id: randomUUID,
};

export const handler = (event: SQSEvent, context: Context) => {
  // Keep the lease valid until Lambda has stopped this invocation.
  const leaseDeadline = Date.now() + context.getRemainingTimeInMillis() + 1000;
  return ingest(event, { ...dependencies, leaseDeadline });
};
