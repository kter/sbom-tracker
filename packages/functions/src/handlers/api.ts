import { randomBytes, randomUUID } from "node:crypto";
import type { APIGatewayProxyEventV2, APIGatewayProxyEventV2WithJWTAuthorizer } from "aws-lambda";
import { isAnalysisJustification, isAnalysisResponse, isAnalysisState, isSeverityLevel, normalizePurl } from "@sbom-tracker/core";
import { createUploadPresigner } from "../adapters/aws.js";
import { createDynamoRepository } from "../adapters/dynamo-repository.js";
import { requiredEnv, uploadUrlTtlSeconds } from "../config.js";
import { BadRequest } from "../errors.js";
import { createRouter, json, jsonBody } from "../http/router.js";
import { createAnalysisService } from "../services/analysis.js";
import type { AnalysisUpdate } from "../services/analysis.js";
import { createPortfolioService } from "../services/portfolio.js";
import { createProjectsService } from "../services/projects.js";

const repository = createDynamoRepository(requiredEnv("TABLE_NAME"));
const analysis = createAnalysisService(repository);
const portfolio = createPortfolioService(repository);
const projects = createProjectsService({
  repository,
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

function findingState(state = "open") {
  if (state !== "open" && state !== "resolved" && state !== "all") throw new BadRequest("Invalid finding state");
  return state;
}

function suppressionFilter(suppressed = "false") {
  if (suppressed !== "false" && suppressed !== "true" && suppressed !== "all") throw new BadRequest("Invalid suppressed filter");
  return suppressed;
}

function severityFilter(severity?: string) {
  if (severity !== undefined && !isSeverityLevel(severity)) throw new BadRequest("Invalid severity");
  return severity;
}

function analysisText(value: unknown, field: string) {
  if (value !== undefined && (typeof value !== "string" || value.length > 4000)) {
    throw new BadRequest(`${field} must be a string of at most 4000 characters`);
  }
  return value;
}

function analysisUpdate(event: APIGatewayProxyEventV2): AnalysisUpdate {
  const { analysisState, analysisJustification, analysisResponse, analysisDetails, suppressed, comment } = jsonBody(event);
  if (analysisState !== undefined && !isAnalysisState(analysisState)) throw new BadRequest("Invalid analysisState");
  if (analysisJustification !== undefined && !isAnalysisJustification(analysisJustification)) {
    throw new BadRequest("Invalid analysisJustification");
  }
  if (analysisResponse !== undefined && !isAnalysisResponse(analysisResponse)) throw new BadRequest("Invalid analysisResponse");
  if (suppressed !== undefined && typeof suppressed !== "boolean") throw new BadRequest("suppressed must be a boolean");
  return {
    analysisState, analysisJustification, analysisResponse, suppressed,
    analysisDetails: analysisText(analysisDetails, "analysisDetails"), comment: analysisText(comment, "comment"),
  };
}

function auditCommenter(event: APIGatewayProxyEventV2): string {
  const claims = (event as APIGatewayProxyEventV2WithJWTAuthorizer).requestContext.authorizer?.jwt?.claims;
  for (const name of ["email", "cognito:username", "sub"]) {
    const value = claims?.[name];
    if (typeof value === "string" && value) return value;
  }
  return "unknown";
}

export const handler = createRouter([
  ["POST", "/v1/projects/:projectId/bom-uploads", async (_event, { projectId }) =>
    json(200, await projects.createUpload(resourceId(projectId)))],
  ["GET", "/v1/projects/:projectId/findings", async (event, { projectId }) => {
    const { state, includeSuppressed } = event.queryStringParameters ?? {};
    return json(200, await projects.listFindings(
      resourceId(projectId), findingState(state), pagination(event), includeSuppressed === "true" ? "all" : "false",
    ));
  }],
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
  ["GET", "/ui/projects/:projectId/findings", async (event, { projectId }) => {
    const { state, suppressed } = event.queryStringParameters ?? {};
    return json(200, await projects.listFindings(
      resourceId(projectId), findingState(state), pagination(event), suppressionFilter(suppressed),
    ));
  }],
  ["GET", "/ui/projects/:projectId/findings/:findingId/analysis", async (_event, { projectId, findingId }) =>
    json(200, await analysis.getAnalysis(resourceId(projectId), findingKey(findingId)))],
  ["PUT", "/ui/projects/:projectId/findings/:findingId/analysis", async (event, { projectId, findingId }) =>
    json(200, await analysis.recordAnalysis(
      resourceId(projectId), findingKey(findingId), analysisUpdate(event), auditCommenter(event), new Date(),
    ))],
  ["GET", "/ui/components", async (event) =>
    json(200, await portfolio.listComponents({ ...pagination(event), q: event.queryStringParameters?.q }))],
  ["GET", "/ui/component", async (event) =>
    json(200, await portfolio.getComponent(event.queryStringParameters?.purl ?? ""))],
  ["GET", "/ui/vulnerabilities", async (event) => {
    const { q, severity } = event.queryStringParameters ?? {};
    return json(200, await portfolio.listVulnerabilities({ ...pagination(event), q, severity: severityFilter(severity) }));
  }],
  ["GET", "/ui/findings", async (event) => {
    const { state, suppressed, severity, analysisState, q, groupBy, offset = "0" } = event.queryStringParameters ?? {};
    if (analysisState !== undefined && !isAnalysisState(analysisState)) throw new BadRequest("Invalid analysisState");
    if (groupBy !== undefined && groupBy !== "vulnerability") throw new BadRequest("Invalid groupBy");
    if (!/^\d+$/.test(offset) || !Number.isSafeInteger(Number(offset))) {
      throw new BadRequest("offset must be a non-negative integer");
    }
    return json(200, await portfolio.listPortfolioFindings({
      state: findingState(state), suppressed: suppressionFilter(suppressed), severity: severityFilter(severity),
      analysisState, q, groupBy, limit: pagination(event).limit, offset: Number(offset),
    }));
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
