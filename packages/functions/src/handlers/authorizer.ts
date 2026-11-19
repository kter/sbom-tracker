import type { APIGatewayRequestAuthorizerEventV2 } from "aws-lambda";
import { createDynamoRepository } from "../adapters/dynamo-repository.js";
import { requiredEnv } from "../config.js";
import { hashApiKey } from "../services/projects.js";

const repository = createDynamoRepository(requiredEnv("TABLE_NAME"));

export const handler = async (
  event: APIGatewayRequestAuthorizerEventV2,
): Promise<{ isAuthorized: false } | { isAuthorized: true; context: { keyId: string } }> => {
  const header = Object.entries(event.headers ?? {}).find(([name]) => name.toLowerCase() === "x-api-key");
  const rawKey = header?.[1];
  if (!rawKey) return { isAuthorized: false };
  const key = await repository.getApiKey(hashApiKey(rawKey));
  return key ? { isAuthorized: true, context: { keyId: key.keyId } } : { isAuthorized: false };
};
