import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { OsvClient } from "@sbom-tracker/core";
import type { Finding, Vulnerability } from "../src/repository.js";
import { analyze } from "../src/services/analyze.js";
import { memory, now, project, sqs, timestamp } from "./fakes.js";

const purl = "pkg:npm/%40example/tool@1";
const old = "2026-10-01T00:00:00.000Z";
const cached: Vulnerability = {
  id: "returns", modified: old, severity: "LOW", aliases: [], cvssVectors: [], references: [], fetchedAt: old,
};

function setup() {
  const db = memory();
  const notify = vi.fn(async (_subject: string, _body: string) => {});
  const queryBatch = vi.fn<OsvClient["queryBatch"]>();
  const getVulnerability = vi.fn<OsvClient["getVulnerability"]>(async (id) => ({
    id, summary: "Example vulnerability", modified: timestamp, severity: [{ score: "CVSS:3.1/example" }],
    aliases: ["CVE-2026-0000"], references: [{ type: "ADVISORY", url: "https://example.test" }],
    database_specific: { severity: "HIGH" },
  }));
  let nextId = 0;
  const dependencies = { repository: db.repository, osv: { queryBatch, getVulnerability }, notify, now, id: () => String(++nextId) };
  const addProject = async (id: string) => {
    db.projects.set(id, project(id));
    await db.repository.writeComponents(id, [{ key: purl, name: "tool", purl, licenses: [] }], []);
  };
  const store = (vulnId: string, state: Finding["state"]) => db.storeFinding({
    purl, projectId: "p1", vulnId, state, severity: "LOW", firstSeenAt: old, updatedAt: old,
  });
  return { db, notify, queryBatch, getVulnerability, dependencies, addProject, store };
}

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => vi.restoreAllMocks());

describe("analyze", () => {
  it("adds, resolves and reopens findings, preserves suppression and reuses the cache", async () => {
    const { db, notify, queryBatch, getVulnerability, dependencies, addProject, store } = setup();
    await addProject("p1");
    await addProject("p2");
    db.vulnerabilities.set(cached.id, cached);
    for (const id of ["reports", "ignored"]) db.vulnerabilities.set(id, { ...cached, id });
    store("returns", "resolved");
    store("gone", "open");
    store("reports", "suppressed");
    store("ignored", "suppressed");
    queryBatch.mockResolvedValue(new Map([[purl, ["new", "returns", "reports", "new"]]]));
    const event = sqs(["scan", { purls: ["pkg:npm/@example/tool@1?foo=bar", purl, "pkg:npm/no-version"] }]);

    expect(await analyze(event, dependencies)).toEqual({ batchItemFailures: [] });
    expect(queryBatch).toHaveBeenCalledExactlyOnceWith([purl]);
    expect(getVulnerability).toHaveBeenCalledExactlyOnceWith("new");
    expect(db.vulnerabilities.get("new")).toMatchObject({
      severity: "HIGH", cvssVectors: ["CVSS:3.1/example"], aliases: ["CVE-2026-0000"],
      references: [{ type: "ADVISORY", url: "https://example.test" }], fetchedAt: timestamp,
    });
    expect(await db.repository.getFinding("p1", { purl, vulnId: "gone" })).toMatchObject({ state: "resolved", updatedAt: timestamp });
    expect(await db.repository.getFinding("p1", { purl, vulnId: "returns" })).toMatchObject({
      state: "open", firstSeenAt: old, updatedAt: timestamp, severity: "LOW",
    });
    expect(await db.repository.getFinding("p1", { purl, vulnId: "new" })).toMatchObject({
      state: "open", summary: "Example vulnerability", severity: "HIGH", firstSeenAt: timestamp,
    });
    expect(await db.repository.getFinding("p1", { purl, vulnId: "reports" })).toMatchObject({ state: "suppressed", updatedAt: old });
    expect(await db.repository.getFinding("p1", { purl, vulnId: "ignored" })).toMatchObject({ state: "suppressed", updatedAt: old });
    expect(db.packages.get(purl)?.lastCheckedAt).toBe(timestamp);
    expect(notify).toHaveBeenCalledTimes(1);
    expect(notify.mock.calls[0]?.[1]).toContain(`p1 ${purl} returns LOW`);
    expect(notify.mock.calls[0]?.[1]).not.toContain(" gone ");
    expect(await analyze(event, dependencies)).toEqual({ batchItemFailures: [] });
    expect(notify).toHaveBeenCalledTimes(1);
  });

  it("publishes once across records with a 50-finding cap and reports only failed SQS messages", async () => {
    const { notify, queryBatch, dependencies, addProject } = setup();
    const secondPurl = "pkg:npm/other@1";
    for (let index = 0; index < 52; index++) await addProject(`project-${index}`);
    await dependencies.repository.writeComponents("project-0", [
      { key: secondPurl, name: "other", purl: secondPurl, licenses: [] },
    ], []);
    queryBatch.mockResolvedValue(new Map([[purl, ["new"]], [secondPurl, ["new"]]]));
    const result = await analyze(sqs(
      ["valid", { purls: [purl] }], ["invalid", { purls: [17] }], ["other", { purls: [secondPurl] }],
    ), dependencies);

    expect(result).toEqual({ batchItemFailures: [{ itemIdentifier: "invalid" }] });
    expect(notify).toHaveBeenCalledTimes(1);
    const [subject, message] = notify.mock.calls[0]!;
    expect(subject.length).toBeLessThanOrEqual(100);
    expect(message.split("\n")).toHaveLength(51);
    expect(message).toContain(`project-0 ${purl} new HIGH`);
    expect(message).toMatch(/\.\.\.and 3 more$/);
  });

  it("retries the notification after SNS fails without reopening or refetching the finding", async () => {
    const { db, queryBatch, notify, getVulnerability, dependencies, addProject } = setup();
    await addProject("p1");
    queryBatch.mockResolvedValue(new Map([[purl, ["new"]]]));
    notify.mockRejectedValueOnce(new Error("SNS unavailable"));
    const event = sqs(["retry", { purls: [purl] }], ["unrelated", { purls: ["pkg:npm/unknown@1"] }]);

    expect(await analyze(event, dependencies)).toEqual({ batchItemFailures: [{ itemIdentifier: "retry" }] });
    expect([...db.findings.values()][0]).toMatchObject({ state: "open", pendingNotification: "1" });
    expect(await analyze(event, dependencies)).toEqual({ batchItemFailures: [] });
    expect([...db.findings.values()][0]?.pendingNotification).toBeUndefined();
    expect(getVulnerability).toHaveBeenCalledTimes(1);
    expect(notify).toHaveBeenCalledTimes(2);
    expect(notify.mock.calls[0]).toEqual(notify.mock.calls[1]);
  });
});
