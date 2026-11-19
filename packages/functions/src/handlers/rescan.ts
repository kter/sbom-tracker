import { createQueueSender } from "../adapters/aws.js";
import { createDynamoRepository } from "../adapters/dynamo-repository.js";
import { requiredEnv } from "../config.js";
import { rescan } from "../services/rescan.js";

const dependencies = {
  repository: createDynamoRepository(requiredEnv("TABLE_NAME")),
  send: createQueueSender(requiredEnv("ANALYZE_QUEUE_URL")),
  now: () => new Date(),
};

export const handler = () => rescan(dependencies);
