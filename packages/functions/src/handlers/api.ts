import { randomBytes, randomUUID } from "node:crypto";
import type { APIGatewayProxyEventV2 } from "aws-lambda";
import { normalizePurl } from "@sbom-tracker/core";
import { createUploadPresigner } from "../adapters/aws.js";
import { createDynamoRepository } from "../adapters/dynamo-repository.js";
import { requiredEnv, uploadUrlTtlSeconds } from "../config.js";
import { BadRequest, createRouter, json, jsonBody } from "../http/router.js";
import { createProjectsService } from "../services/projects.js";

const projects = createProjectsService({
  repository: createDynamoRepository(requiredEnv("TABLE_NAME")),
  presignUpload: createUploadPresigner(requiredEnv("BUCKET_NAME")),
  uploadUrlTtl: uploadUrlTtlSeconds(),
  now: () => new Date(),
  id: randomUUID,
  keyBytes: () => randomBytes(32),
});

function pagination({ queryStringParameters }: APIGatewayProxyEventV2) {
  const { limit, nextToken } = queryStringParameters ?? {};
  if (limit !== undefined && (!/^\d+$/.test(limit) || Number(limit) < 1 || Number(limit) > 200)) {
    throw new BadRequest("limit must be an integer from 1 through 200");
  }
  return { limit: limit === undefined ? 50 : Number(limit), nextToken };
}

function nameFrom(body: Record<string, unknown>) {
  if (typeof body.name !== "string" || !body.name.trim()) throw new BadRequest("name is required");
  return body.name.trim();
}

function resourceId(value: string | undefined) {
  if (!value || Buffer.byteLength(value) > 2040) throw new BadRequest("Invalid resource id");
  return value;
}

function findingKey(id: string | undefined) {
  if (!id) throw new BadRequest("Invalid findingId");
  const bytes = Buffer.from(id, "base64url");
  if (bytes.toString("base64url") !== id) throw new BadRequest("Invalid findingId");
  let parts: unknown;
  try {
    parts = JSON.parse(bytes.toString("utf8"));
  } catch {
    throw new BadRequest("Invalid findingId");
  }
  if (!Array.isArray(parts) || parts.length !== 2 || typeof parts[0] !== "string" ||
      typeof parts[1] !== "string" || !parts[1]) throw new BadRequest("Invalid findingId");
  const purl = normalizePurl(parts[0]);
  const vulnId = parts[1];
  if (!purl || Buffer.byteLength(`FINDING#${purl}#${vulnId}`) > 1024) {
    throw new BadRequest("Invalid findingId");
  }
  return { purl, vulnId };
}

async function listFindings(event: APIGatewayProxyEventV2, { projectId }: Record<string, string>) {
  const state = event.queryStringParameters?.state ?? "open";
  if (state !== "open" && state !== "all" && state !== "resolved" && state !== "suppressed") {
    throw new BadRequest("Invalid finding state");
  }
  return json(200, await projects.listFindings(resourceId(projectId), state, pagination(event)));
}

export const handler = createRouter([
  ["POST", "/v1/projects/:projectId/bom-uploads", async (_event, { projectId }) =>
    json(200, await projects.createUpload(resourceId(projectId)))],
  ["GET", "/v1/projects/:projectId/findings", listFindings],
  ["GET", "/ui/projects", async (event) => json(200, await projects.listProjects(pagination(event)))],
  ["POST", "/ui/projects", async (event) => {
    const body = jsonBody(event);
    const name = nameFrom(body);
    if (body.version !== undefined && typeof body.version !== "string") throw new BadRequest("version must be a string");
    const version = body.version?.trim() ?? "";
    if (Buffer.byteLength(`${name}#${version}`) > 1024) throw new BadRequest("name and version are too long");
    return json(201, await projects.createProject(name, version));
  }],
  ["GET", "/ui/projects/:projectId", async (_event, { projectId }) =>
    json(200, await projects.getProject(resourceId(projectId)))],
  ["GET", "/ui/projects/:projectId/components", async (event, { projectId }) =>
    json(200, await projects.listComponents(resourceId(projectId), pagination(event)))],
  ["GET", "/ui/projects/:projectId/findings", listFindings],
  ["PATCH", "/ui/projects/:projectId/findings/:findingId", async (event, { projectId, findingId }) => {
    const { state } = jsonBody(event);
    if (state !== "open" && state !== "suppressed") throw new BadRequest("state must be open or suppressed");
    return json(200, await projects.setFindingState(resourceId(projectId), findingKey(findingId), state));
  }],
  ["GET", "/ui/vulns/:vulnId", async (_event, { vulnId }) =>
    json(200, await projects.getVulnerability(resourceId(vulnId)))],
  ["POST", "/ui/api-keys", async (event) => {
    const name = nameFrom(jsonBody(event));
    if (Buffer.byteLength(name) > 400_000) throw new BadRequest("name is too long");
    return json(201, await projects.createApiKey(name));
  }],
  ["GET", "/ui/api-keys", async (event) => json(200, await projects.listApiKeys(pagination(event)))],
  ["DELETE", "/ui/api-keys/:keyId", async (_event, { keyId }) => {
    await projects.deleteApiKey(resourceId(keyId));
    return { statusCode: 204 };
  }],
]);
