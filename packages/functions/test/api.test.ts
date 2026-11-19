import { createHash } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createRouter, json, jsonBody } from "../src/http/router.js";
import { auth, http, memory, project, timestamp } from "./fakes.js";

const aws = vi.hoisted(() => ({ repository: vi.fn(), presigner: vi.fn() }));
vi.mock("../src/adapters/dynamo-repository.js", () => ({ createDynamoRepository: aws.repository }));
vi.mock("../src/adapters/aws.js", () => ({ createUploadPresigner: () => aws.presigner }));

beforeEach(() => {
  vi.resetModules();
  vi.resetAllMocks();
  vi.stubEnv("TABLE_NAME", "Tracker");
  vi.stubEnv("BUCKET_NAME", "sboms");
  vi.stubEnv("UPLOAD_URL_TTL_SECONDS", undefined);
  vi.stubEnv("ANALYZE_QUEUE_URL", undefined);
  vi.stubEnv("NOTIFY_TOPIC_ARN", undefined);
  vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

const body = (value: unknown) => ({ body: JSON.stringify(value) });

async function api() {
  const db = memory();
  aws.repository.mockReturnValue(db.repository);
  const { handler } = await import("../src/handlers/api.js");
  return { db, handler };
}

describe("router", () => {
  const route = createRouter([["POST", "/items/:name", async (event, { name }) =>
    json(201, { name, ...jsonBody(event) })]]);

  it("matches method and path, decodes path parameters and reads base64 JSON", async () => {
    const response = await route(http("POST", "/items/some%20name", {
      body: Buffer.from('{"ok":true}').toString("base64"), isBase64Encoded: true,
    }));
    expect(response).toEqual({
      statusCode: 201, headers: { "content-type": "application/json" }, body: '{"name":"some name","ok":true}',
    });
    expect(await route(http("GET", "/items/some%20name"))).toMatchObject({ statusCode: 404 });
    expect(await route(http("POST", "/items/some/extra"))).toMatchObject({ statusCode: 404 });
    expect(await route(http("POST", "/items/%ZZ"))).toMatchObject({ statusCode: 400 });
    expect(await route(http("POST", "/items/some", body([])))).toMatchObject({ statusCode: 400 });
  });
});

describe("API handler", () => {
  it("validates requests, maps missing resources and conflicts, and hides unexpected errors", async () => {
    const { db, handler } = await api();
    const created = await handler(http("POST", "/ui/projects", body({ name: "app" })));
    const value = JSON.parse(created.body!);
    expect(created.statusCode).toBe(201);
    expect(value).toMatchObject({ name: "app", version: "", componentCount: 0, openFindingCount: 0 });
    expect(await handler(http("GET", `/ui/projects/${value.id}`))).toMatchObject({
      statusCode: 200, body: created.body,
    });
    expect(await handler(http("POST", "/ui/projects", body({ name: "app", version: "" })))).toMatchObject({ statusCode: 409 });
    expect(await handler(http("POST", "/ui/projects", body({ name: "app", version: "1" })))).toMatchObject({ statusCode: 201 });
    for (const invalid of [{ name: " " }, { name: 5 }, { name: "app", version: null }]) {
      expect(await handler(http("POST", "/ui/projects", body(invalid)))).toMatchObject({ statusCode: 400 });
    }
    expect(await handler(http("POST", "/ui/projects", { body: "{" }))).toMatchObject({ statusCode: 400 });
    expect(await handler(http("GET", "/ui/projects/missing"))).toMatchObject({
      statusCode: 404, body: '{"message":"Project not found"}',
    });
    expect(await handler(http("GET", "/invalid"))).toMatchObject({ statusCode: 404 });
    const error = new Error("private exception details");
    vi.spyOn(db.repository, "getProject").mockRejectedValueOnce(error);
    expect(await handler(http("GET", "/ui/projects/p1"))).toMatchObject({
      statusCode: 500, body: '{"message":"Internal server error"}',
    });
    expect(console.error).toHaveBeenCalledWith("API request failed", error);
  });

  it("paginates lists, signs uploads and returns a 404 for missing projects", async () => {
    const { db, handler } = await api();
    db.projects.set("p1", project());
    db.projects.set("p2", project("p2"));
    aws.presigner.mockResolvedValue("https://upload.example.test");
    const upload = await handler(http("POST", "/v1/projects/p1/bom-uploads"));
    expect(upload.statusCode).toBe(200);
    const { uploadId, url, expiresIn } = JSON.parse(upload.body!);
    expect(uploadId).toMatch(/^[0-9a-f-]{36}$/);
    expect(url).toBe("https://upload.example.test");
    expect(expiresIn).toBe(900);
    expect(aws.presigner).toHaveBeenCalledExactlyOnceWith(`sboms/p1/${uploadId}.json`, 900);
    expect(await handler(http("POST", "/v1/projects/missing/bom-uploads"))).toMatchObject({ statusCode: 404 });

    const first = await handler(http("GET", "/ui/projects", { queryStringParameters: { limit: "1" } }));
    const second = await handler(http("GET", "/ui/projects", { queryStringParameters: { nextToken: "1" } }));
    expect(JSON.parse(first.body!)).toEqual({ items: [project()], nextToken: "1" });
    expect(JSON.parse(second.body!)).toEqual({ items: [project("p2")] });
    expect(await handler(http("GET", "/ui/projects", { queryStringParameters: { limit: "201" } })))
      .toMatchObject({ statusCode: 400 });
    const { InvalidPageToken: TokenError } = await import("../src/repository.js");
    vi.spyOn(db.repository, "listProjects").mockRejectedValueOnce(new TokenError());
    expect(await handler(http("GET", "/ui/projects", { queryStringParameters: { nextToken: "invalid" } })))
      .toMatchObject({ statusCode: 400, body: '{"message":"Invalid nextToken"}' });
    await db.repository.writeComponents("p1", [{ key: "nopurl", name: "test", licenses: [] }], []);
    const components = await handler(http("GET", "/ui/projects/p1/components"));
    expect(JSON.parse(components.body!).items).toHaveLength(1);
  });

  it("filters findings, validates manual transitions and returns cached vulnerabilities with affected projects", async () => {
    const { db, handler } = await api();
    const purl = "pkg:npm/%40scope/library@1";
    const finding = {
      purl, projectId: "p1", vulnId: "OSV-1", state: "open",
      severity: "HIGH", firstSeenAt: timestamp, updatedAt: timestamp, pendingNotification: "internal",
    } as const;
    db.storeFinding(finding);
    db.storeFinding({ ...finding, vulnId: "OSV-2", state: "resolved" });
    db.storeFinding({ ...finding, projectId: "p2", state: "resolved" });
    db.vulnerabilities.set("OSV-1", {
      id: "OSV-1", modified: timestamp, severity: "HIGH", cvssVectors: [], aliases: [], references: [], fetchedAt: timestamp,
    });
    const ciPath = "/v1/projects/p1/findings";
    const uiPath = "/ui/projects/p1/findings";
    const findingId = Buffer.from(JSON.stringify([purl, "OSV-1"])).toString("base64url");
    const { items } = JSON.parse((await handler(http("GET", ciPath))).body!);
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({ purl, findingId, state: "open" });
    expect(items[0]).not.toHaveProperty("pendingNotification");
    const all = await handler(http("GET", uiPath, { queryStringParameters: { state: "all" } }));
    expect(JSON.parse(all.body!).items).toHaveLength(2);
    expect(await handler(http("GET", uiPath, { queryStringParameters: { state: "bad" } }))).toMatchObject({ statusCode: 400 });
    expect(await handler(http("PATCH", `${uiPath}/${findingId}`, body({ state: "resolved" })))).toMatchObject({ statusCode: 400 });
    expect(await handler(http("PATCH", `${uiPath}/bad`, body({ state: "open" })))).toMatchObject({ statusCode: 400 });
    const normalizedId = Buffer.from(JSON.stringify(["pkg:npm/@scope/library@1", "OSV-1"])).toString("base64url");
    const patched = await handler(http("PATCH", `${uiPath}/${normalizedId}`, body({ state: "suppressed" })));
    expect(JSON.parse(patched.body!)).toMatchObject({ state: "suppressed", findingId });
    const missingId = Buffer.from(JSON.stringify([purl, "missing"])).toString("base64url");
    expect(await handler(http("PATCH", `${uiPath}/${missingId}`, body({ state: "open" })))).toMatchObject({ statusCode: 404 });
    const resolvedId = Buffer.from(JSON.stringify([purl, "OSV-2"])).toString("base64url");
    for (const state of ["open", "suppressed"]) {
      expect(await handler(http("PATCH", `${uiPath}/${resolvedId}`, body({ state })))).toMatchObject({ statusCode: 409 });
    }
    const stillResolved = await handler(http("GET", uiPath, { queryStringParameters: { state: "resolved" } }));
    expect(JSON.parse(stillResolved.body!).items).toMatchObject([{ vulnId: "OSV-2", state: "resolved" }]);
    const cached = await handler(http("GET", "/ui/vulns/OSV-1"));
    expect(JSON.parse(cached.body!)).toMatchObject({ id: "OSV-1", projectIds: ["p1"] });
    expect(await handler(http("GET", "/ui/vulns/missing"))).toMatchObject({ statusCode: 404 });
  });

  it("returns raw keys only on creation and supports authorization and revocation", async () => {
    const { db, handler } = await api();
    vi.stubEnv("BUCKET_NAME", undefined);
    const { handler: authorize } = await import("../src/handlers/authorizer.js");
    const created = await handler(http("POST", "/ui/api-keys", body({ name: "CI" })));
    const { keyId, key, name } = JSON.parse(created.body!);
    expect(created.statusCode).toBe(201);
    expect(key).toMatch(/^sbt_[\w-]{43}$/);
    const digest = createHash("sha256").update(key).digest("hex");
    expect(db.apiKeys.get(digest)).toMatchObject({ keyId, name, prefix: key.slice(0, 8) });
    const listed = await handler(http("GET", "/ui/api-keys"));
    expect(JSON.parse(listed.body!).items[0]).toEqual(db.apiKeys.get(digest));
    expect(listed.body).not.toContain(key);
    expect(listed.body).not.toContain(digest);
    expect(await authorize(auth({ "X-API-KEY": key }))).toEqual({ isAuthorized: true, context: { keyId } });
    expect(await authorize(auth({ "x-api-key": "invalid" }))).toEqual({ isAuthorized: false });
    expect(await authorize(auth({}))).toEqual({ isAuthorized: false });
    const path = `/ui/api-keys/${keyId}`;
    expect(await handler(http("DELETE", path))).toEqual({ statusCode: 204 });
    expect(await authorize(auth({ "x-api-key": key }))).toEqual({ isAuthorized: false });
    expect(await handler(http("DELETE", path))).toMatchObject({ statusCode: 404 });
  });
});
