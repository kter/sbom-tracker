import { DEFAULT_ANALYSIS } from "@sbom-tracker/core";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createRouter, json, jsonBody } from "../src/http/router.js";
import { finding, http, project, timestamp } from "./fakes.js";

const aws = vi.hoisted(() => ({ repository: vi.fn() }));
vi.mock("../src/adapters/dynamo-repository.js", () => ({ createDynamoRepository: aws.repository }));

beforeEach(() => {
  vi.resetModules();
  vi.resetAllMocks();
  vi.stubEnv("TABLE_NAME", "Tracker");
  vi.stubEnv("BUCKET_NAME", undefined);
  vi.stubEnv("ANALYZE_QUEUE_URL", undefined);
  vi.stubEnv("NOTIFY_TOPIC_ARN", undefined);
  vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

const body = (value: unknown) => ({ body: JSON.stringify(value) });
const findingIdFor = (purl: string, vulnId: string) => Buffer.from(JSON.stringify([purl, vulnId])).toString("base64url");

async function api() {
  const { memory } = await import("./fakes.js");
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
  it("renames a project, supports partial updates, and skips an unchanged normalized name and version", async () => {
    const { db, handler } = await api();
    const original = { ...project(), name: "app", version: "1", componentCount: 3 };
    db.projects.set(original.id, original);
    const update = vi.spyOn(db.repository, "updateProject");
    const patch = (data: unknown) => handler(http("PATCH", "/ui/projects/p1", body(data)));

    const renamed = await patch({ name: "  renamed  " });
    expect(renamed.statusCode).toBe(200);
    expect(JSON.parse(renamed.body!)).toEqual({ ...original, name: "renamed" });
    const versionCleared = await patch({ version: "  " });
    expect(versionCleared.statusCode).toBe(200);
    expect(JSON.parse(versionCleared.body!)).toEqual({ ...original, name: "renamed", version: "" });
    update.mockClear();
    expect(await patch({ name: " renamed ", version: "" })).toEqual(versionCleared);
    expect(update).not.toHaveBeenCalled();
    expect(await handler(http("GET", "/ui/projects/p1"))).toEqual(versionCleared);
    expect(await handler(http("POST", "/ui/projects", body({ name: "app", version: "1" }))))
      .toMatchObject({ statusCode: 201 });
  });

  it("rejects invalid updates, missing projects, and duplicate names and versions", async () => {
    const { db, handler } = await api();
    db.projects.set("p1", { ...project(), version: "1" });
    db.projects.set("p2", { ...project("p2"), name: "existing", version: "1" });
    const patch = (data: unknown) => handler(http("PATCH", "/ui/projects/p1", body(data)));
    for (const invalid of [{}, { unused: true }, { name: " " }, { name: null }, { version: 1 }, { version: null },
      { name: "é".repeat(512) }]) {
      expect(await patch(invalid)).toMatchObject({ statusCode: 400 });
    }
    expect(await patch({ name: "existing" })).toMatchObject({
      statusCode: 409, body: '{"message":"A project with this name and version already exists"}',
    });
    expect(await handler(http("PATCH", "/ui/projects/missing", body({ version: "" }))))
      .toMatchObject({ statusCode: 404, body: '{"message":"Project not found"}' });
    expect(db.projects.get("p1")).toMatchObject({ name: "p1", version: "1" });
  });

  it("re-reads a concurrently changed project before retrying a partial update and bounds retries", async () => {
    const { db, handler } = await api();
    db.projects.set("p1", project());
    const update = vi.spyOn(db.repository, "updateProject").mockImplementationOnce(async (current) => {
      db.projects.set("p1", { ...current, version: "new version" });
      return false;
    });
    const patch = (name: string) => handler(http("PATCH", "/ui/projects/p1", body({ name })));
    const result = await patch("new name");
    expect(result.statusCode).toBe(200);
    expect(JSON.parse(result.body!)).toMatchObject({ name: "new name", version: "new version" });
    expect(update).toHaveBeenCalledTimes(2);
    update.mockClear().mockResolvedValue(false);
    expect(await patch("another name")).toMatchObject({ statusCode: 409 });
    expect(update).toHaveBeenCalledTimes(4);
  });

  it("rejects deletion during ingest and returns an empty 204 after removing the project", async () => {
    const { db, handler } = await api();
    db.projects.set("p1", project());
    const value = finding();
    db.storeFinding(value);
    await db.repository.writeComponents("p1", [{ key: value.purl, purl: value.purl, name: "lib", licenses: [] }], []);
    await db.repository.writeAnalysis(value, value.analysis, { timestamp, commenter: "tester", comments: ["note"] });
    await db.repository.ensurePackage(value.purl);
    await db.repository.acquireIngestLease("p1", timestamp, "ingest", timestamp, new Date(Date.now() + 60_000).toISOString());
    const remove = () => handler(http("DELETE", "/ui/projects/p1"));

    expect(await remove()).toMatchObject({ statusCode: 409, body: expect.stringContaining("retry shortly") });
    expect(db.projects.has("p1")).toBe(true);
    await db.repository.releaseIngestLease("p1", "ingest");
    expect(await remove()).toEqual({ statusCode: 204 });
    expect(db.projects.has("p1")).toBe(false);
    expect(db.components.has("p1")).toBe(false);
    expect(db.findings.size).toBe(0);
    expect(await db.repository.listAuditTrail("p1", value)).toEqual([]);
    expect(db.packages.has(value.purl)).toBe(true);
    expect(await remove()).toMatchObject({ statusCode: 404 });
  });

  it("returns 500 on failed cleanup and accepts deletion again with only project rows left", async () => {
    const { db, handler } = await api();
    db.projects.set("p1", project());
    db.storeFinding(finding());
    vi.spyOn(db.repository, "deleteProject").mockImplementationOnce(async (id) => {
      db.projects.delete(id);
      throw new Error("Batch cleanup failed");
    });
    const remove = () => handler(http("DELETE", "/ui/projects/p1"));
    expect(await remove()).toMatchObject({ statusCode: 500 });
    expect(await handler(http("GET", "/ui/projects/p1"))).toMatchObject({ statusCode: 404 });
    expect(await remove()).toEqual({ statusCode: 204 });
    expect(db.findings.size).toBe(0);
    expect(await remove()).toMatchObject({ statusCode: 404 });
  });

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

  it("paginates projects, rejects invalid pagination and lists project components", async () => {
    const { db, handler } = await api();
    db.projects.set("p1", project());
    db.projects.set("p2", project("p2"));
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

  it("filters project findings, blocks manual transitions and exposes scores on vulnerability detail", async () => {
    const { db, handler } = await api();
    const purl = "pkg:npm/%40scope/library@1";
    const value = finding({ purl, pendingNotification: "internal", cvssScore: 7.8 });
    db.storeFinding(value);
    db.storeFinding({ ...value, vulnId: "OSV-2", state: "resolved" });
    db.storeFinding({ ...value, vulnId: "OSV-3", analysis: { ...DEFAULT_ANALYSIS, suppressed: true } });
    db.storeFinding({ ...value, projectId: "p2", state: "resolved" });
    db.vulnerabilities.set("OSV-1", {
      id: "OSV-1", modified: timestamp, severity: "HIGH", cvssVectors: [], cvssScore: 7.8, cvssV3Score: 8.8, cvssV4Score: 7.8,
      aliases: [], references: [], fetchedAt: timestamp, scoringVersion: 2,
    });
    const uiPath = "/ui/projects/p1/findings";
    const findingId = findingIdFor(purl, "OSV-1");
    const { items } = JSON.parse((await handler(http("GET", uiPath))).body!);
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({ purl, findingId, state: "open", analysis: DEFAULT_ANALYSIS, cvssScore: 7.8 });
    expect(items[0]).not.toHaveProperty("pendingNotification");
    expect(items[0]).not.toHaveProperty("cvssV3Score");
    expect(items[0]).not.toHaveProperty("cvssV4Score");
    const all = await handler(http("GET", uiPath, { queryStringParameters: { state: "all" } }));
    expect(JSON.parse(all.body!).items).toHaveLength(2);
    const suppressed = await handler(http("GET", uiPath, { queryStringParameters: { suppressed: "true" } }));
    expect(JSON.parse(suppressed.body!).items).toMatchObject([{ vulnId: "OSV-3", state: "open", analysis: { suppressed: true } }]);
    const inclusive = await handler(http("GET", uiPath, { queryStringParameters: { state: "all", suppressed: "all" } }));
    expect(JSON.parse(inclusive.body!).items).toHaveLength(3);
    expect(await handler(http("GET", uiPath, { queryStringParameters: { state: "suppressed" } }))).toMatchObject({ statusCode: 400 });
    expect(await handler(http("GET", uiPath, { queryStringParameters: { suppressed: "invalid" } }))).toMatchObject({ statusCode: 400 });
    expect(await handler(http("PATCH", `${uiPath}/${findingId}`, body({ state: "open" })))).toMatchObject({ statusCode: 404 });
    const stillResolved = await handler(http("GET", uiPath, { queryStringParameters: { state: "resolved" } }));
    expect(JSON.parse(stillResolved.body!).items).toMatchObject([{ vulnId: "OSV-2", state: "resolved" }]);
    const cached = await handler(http("GET", "/ui/vulns/OSV-1"));
    expect(JSON.parse(cached.body!)).toMatchObject({
      id: "OSV-1", projectIds: ["p1"], cvssScore: 7.8, cvssV3Score: 8.8, cvssV4Score: 7.8,
    });
    expect(JSON.parse(cached.body!)).not.toHaveProperty("scoringVersion");
    expect(await handler(http("GET", "/ui/vulns/missing"))).toMatchObject({ statusCode: 404 });
  });

  it("validates analysis updates and records JWT commenter fallbacks on the UI routes", async () => {
    const { db, handler } = await api();
    const value = finding({ purl: "pkg:npm/%40scope/library@1", state: "resolved", pendingNotification: "internal" });
    db.storeFinding(value);
    const base = "/ui/projects/p1/findings";
    const path = `${base}/${findingIdFor("pkg:npm/@scope/library@1", value.vulnId)}/analysis`;
    const initial = await handler(http("GET", path));
    expect(initial.statusCode).toBe(200);
    expect(JSON.parse(initial.body!)).toMatchObject({ finding: { state: "resolved", analysis: DEFAULT_ANALYSIS }, trail: [] });
    expect(await handler(http("GET", `${base}/bad/analysis`))).toMatchObject({ statusCode: 400 });
    const missing = `${base}/${findingIdFor(value.purl, "missing")}/analysis`;
    expect(await handler(http("GET", missing))).toMatchObject({ statusCode: 404 });
    expect(await handler(http("PUT", missing, body({})))).toMatchObject({ statusCode: 404 });

    for (const update of [
      { analysisState: "open" }, { analysisJustification: null }, { analysisResponse: "NO" }, { suppressed: "true" },
      { analysisDetails: 5 }, { analysisDetails: "x".repeat(4001) }, { comment: "x".repeat(4001) },
    ]) {
      expect(await handler(http("PUT", path, body(update)))).toMatchObject({ statusCode: 400 });
    }
    const cases: [Record<string, string>, string][] = [
      [{ email: "reviewer@example.test", "cognito:username": "other", sub: "also-other" }, "reviewer@example.test"],
      [{ "cognito:username": "reviewer", sub: "also-other" }, "reviewer"],
      [{ sub: "claim-sub" }, "claim-sub"],
      [{}, "unknown"],
    ];
    for (const [claims, commenter] of cases) {
      const event = http("PUT", path, body({ comment: "Reviewed", analysisState: "IN_TRIAGE", analysisDetails: "x".repeat(4000) }));
      const requestContext = { ...event.requestContext, authorizer: { jwt: { claims, scopes: [] } } };
      const response = await handler({ ...event, requestContext });
      expect(response.statusCode).toBe(200);
      const { finding, trail } = JSON.parse(response.body!);
      expect(finding).toMatchObject({ state: "resolved", analysis: { state: "IN_TRIAGE" } });
      expect(finding).not.toHaveProperty("pendingNotification");
      expect(finding).not.toHaveProperty("analysisRevision");
      expect(trail.at(-1)).toMatchObject({ comment: "Reviewed", commenter });
    }
    vi.spyOn(db.repository, "writeAnalysis").mockResolvedValue(false);
    expect(await handler(http("PUT", path, body({ comment: "Conflict" })))).toMatchObject({ statusCode: 409 });
  });

  it("routes portfolio queries and rejects invalid filters, pagination and component IDs", async () => {
    const { db, handler } = await api();
    const value = finding({ cvssScore: 7.8, aliases: ["PYSEC-1"], fixedVersion: "1.2.6" });
    db.projects.set("p1", project());
    db.storeFinding(value);
    db.packages.set(value.purl, { purl: value.purl });
    await db.repository.writeComponents("p1", [{ purl: value.purl, key: value.purl, name: "library", licenses: [] }], []);
    db.vulnerabilities.set(value.vulnId, {
      id: value.vulnId, modified: timestamp, severity: "HIGH", cvssScore: 7.8, cvssV3Score: 8.8, cvssV4Score: 7.8,
      cvssVectors: [], aliases: value.aliases, references: [], fetchedAt: timestamp, scoringVersion: 3,
      affectedRanges: [{ purl: "pkg:npm/library", type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.2.6" }] }],
    });
    db.vulnerabilities.set("PYSEC-1", { ...db.vulnerabilities.get(value.vulnId)!, id: "PYSEC-1", canonicalId: value.vulnId });
    const get = (path: string, queryStringParameters: Record<string, string> = {}) =>
      handler(http("GET", path, { queryStringParameters }));
    expect(JSON.parse((await get("/ui/components", { q: "LIBRARY", limit: "1" })).body!))
      .toMatchObject({ items: [{ purl: value.purl, name: "library" }] });
    expect(JSON.parse((await get("/ui/component", { purl: value.purl })).body!))
      .toMatchObject({ purl: value.purl, vulnerabilities: [{ id: value.vulnId, fixedVersion: "1.2.6" }] });
    expect(await get("/ui/component")).toMatchObject({ statusCode: 400 });
    expect(await get("/ui/component", { purl: "pkg:npm/missing@1" })).toMatchObject({ statusCode: 404 });
    expect(JSON.parse((await get("/ui/vulnerabilities", { q: "osv", severity: "HIGH" })).body!))
      .toMatchObject({ items: [{ id: value.vulnId, cvssScore: 7.8, cvssV3Score: 8.8, cvssV4Score: 7.8, affectedProjectCount: 1 }] });
    const vulnerabilities = JSON.parse((await get("/ui/vulnerabilities")).body!);
    expect(vulnerabilities.items.map(({ id }: { id: string }) => id)).toEqual([value.vulnId]);
    expect(vulnerabilities.items[0]).not.toHaveProperty("affectedRanges");
    expect(JSON.parse((await get("/ui/vulns/PYSEC-1")).body!))
      .toMatchObject({ id: "PYSEC-1", canonicalId: value.vulnId });
    expect(JSON.parse((await get("/ui/projects/p1/findings")).body!))
      .toMatchObject({ items: [{ vulnId: value.vulnId, aliases: value.aliases, fixedVersion: "1.2.6" }] });
    expect(JSON.parse((await get("/ui/findings")).body!))
      .toMatchObject({ items: [{ vulnId: value.vulnId, aliases: value.aliases, fixedVersion: "1.2.6" }] });
    const grouped = JSON.parse((await get("/ui/findings", { groupBy: "vulnerability", state: "all", suppressed: "all" })).body!);
    expect(grouped).toMatchObject({ items: [{ vulnId: value.vulnId, aliases: value.aliases, projectCount: 1 }], total: 1 });
    expect(grouped.items[0]).not.toHaveProperty("fixedVersion");
    expect(JSON.parse((await get("/ui/findings", { offset: "1" })).body!)).toEqual({ items: [], total: 1 });

    expect(await get("/ui/components", { limit: "0" })).toMatchObject({ statusCode: 400 });
    expect(await get("/ui/vulnerabilities", { severity: "high" })).toMatchObject({ statusCode: 400 });
    const invalidQueries: Record<string, string>[] = [
      { offset: "-1" }, { offset: "1.5" }, { offset: "9007199254740992" }, { limit: "201" },
      { state: "bad" }, { severity: "bad" }, { analysisState: "bad" }, { suppressed: "bad" }, { groupBy: "project" },
    ];
    for (const query of invalidQueries) {
      expect(await get("/ui/findings", query)).toMatchObject({ statusCode: 400 });
    }
  });
});
