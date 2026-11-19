import type { APIGatewayProxyEventV2, APIGatewayProxyStructuredResultV2 } from "aws-lambda";
import { InvalidPageToken } from "../repository.js";
import { Conflict, NotFound } from "../services/projects.js";

type Response = APIGatewayProxyStructuredResultV2;
type RouteHandler = (event: APIGatewayProxyEventV2, params: Record<string, string>) => Promise<Response>;
type Route = [method: string, pattern: string, handle: RouteHandler];

export class BadRequest extends Error {}

export function json(statusCode: number, value: unknown): Response {
  return { statusCode, headers: { "content-type": "application/json" }, body: JSON.stringify(value) };
}

export function jsonBody(event: APIGatewayProxyEventV2): Record<string, unknown> {
  let body: unknown;
  try {
    const text = event.isBase64Encoded ? Buffer.from(event.body ?? "", "base64").toString("utf8") : event.body;
    body = JSON.parse(text ?? "");
  } catch {
    throw new BadRequest("Invalid JSON body");
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new BadRequest("Expected a JSON object");
  return body as Record<string, unknown>;
}

function pathSegments(path: string) {
  try {
    return path.split("/").map((segment) => decodeURIComponent(segment));
  } catch {
    throw new BadRequest("Invalid path encoding");
  }
}

export function createRouter(routes: Route[]) {
  const entries = routes.map(([method, pattern, handle]) => ({ method, segments: pattern.split("/"), handle }));
  return async (event: APIGatewayProxyEventV2): Promise<Response> => {
    try {
      const path = pathSegments(event.rawPath);
      for (const { method, segments, handle } of entries) {
        if (event.requestContext.http.method !== method || path.length !== segments.length) continue;
        const params: Record<string, string> = {};
        const matches = segments.every((segment, index) => {
          const value = path[index]!;
          if (!segment.startsWith(":")) return segment === value;
          if (!value) return false;
          params[segment.slice(1)] = value;
          return true;
        });
        if (matches) return await handle(event, params);
      }
      return json(404, { message: "Route not found" });
    } catch (error) {
      if (error instanceof BadRequest || error instanceof InvalidPageToken) return json(400, { message: error.message });
      if (error instanceof NotFound) return json(404, { message: error.message });
      if (error instanceof Conflict) return json(409, { message: error.message });
      console.error("API request failed", error);
      return json(500, { message: "Internal server error" });
    }
  };
}
