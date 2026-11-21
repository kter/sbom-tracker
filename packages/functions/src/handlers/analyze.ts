import { randomUUID } from "node:crypto";
import type { SQSEvent } from "aws-lambda";
import { createOsvClient } from "@sbom-tracker/core";
import { createNotifier } from "../adapters/aws.js";
import { createDynamoRepository } from "../adapters/dynamo-repository.js";
import { osvBaseUrl, requiredEnv } from "../config.js";
import { analyze } from "../services/analyze.js";

const dependencies = {
  repository: createDynamoRepository(requiredEnv("TABLE_NAME")),
  osv: createOsvClient({ fetch, baseUrl: osvBaseUrl() }),
  notify: createNotifier(requiredEnv("NOTIFY_TOPIC_ARN")),
  webUrl: process.env.WEB_URL?.trim().replace(/\/+$/, "") || undefined,
  now: () => new Date(),
  id: randomUUID,
};

export const handler = (event: SQSEvent) => analyze(event, dependencies);
