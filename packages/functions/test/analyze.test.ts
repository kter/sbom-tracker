import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_ANALYSIS } from "@sbom-tracker/core";
import type { OsvClient } from "@sbom-tracker/core";
import type { Finding, Vulnerability } from "../src/repository.js";
import { createAnalysisService } from "../src/services/analysis.js";
import { analyze } from "../src/services/analyze.js";
import { memory, now, project, sqs, timestamp } from "./fakes.js";

const purl = "pkg:npm/%40example/tool@1";
const old = "2026-10-01T00:00:00.000Z";
const cvssVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
const cached: Vulnerability = {
  id: "returns", modified: old, severity: "LOW", aliases: [], cvssVectors: [], cvssScore: 3.1, references: [], fetchedAt: old,
};
const reviewed = { ...DEFAULT_ANALYSIS, state: "NOT_AFFECTED", details: "Reviewed", suppressed: true } as const;

function setup() {
  const db = memory();
  const notify = vi.fn(async (_subject: string, _body: string) => {});
  const queryBatch = vi.fn<OsvClient["queryBatch"]>();
  const getVulnerability = vi.fn<OsvClient["getVulnerability"]>(async (id) => ({
    id, summary: "Example vulnerability", published: old, modified: timestamp, severity: [{ score: cvssVector }],
    aliases: ["CVE-2026-0000"], references: [{ type: "ADVISORY", url: "https://example.test" }],
    database_specific: { severity: "HIGH" },
  }));
  let nextId = 0;
  const dependencies = { repository: db.repository, osv: { queryBatch, getVulnerability }, notify, now, id: () => String(++nextId) };
  const addProject = async (id: string) => {
    db.projects.set(id, project(id));
    await db.repository.writeComponents(id, [{ key: purl, name: "tool", purl, licenses: [] }], []);
  };
  const store = (vulnId: string, state: Finding["state"], overrides: Partial<Finding> = {}) => db.storeFinding({
    purl, projectId: "p1", vulnId, state, severity: "LOW", firstSeenAt: old, updatedAt: old, analysis: DEFAULT_ANALYSIS, ...overrides,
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
    for (const id of ["reports", "quiet-return"]) db.vulnerabilities.set(id, { ...cached, id });
    const reviewedUnsuppressed = { ...reviewed, suppressed: false };
    store("returns", "resolved", { analysis: reviewedUnsuppressed });
    store("gone", "open");
    store("reports", "open", { analysis: reviewed, pendingNotification: "before-review" });
    store("ignored", "open", { analysis: reviewed });
    store("quiet-return", "resolved", { analysis: reviewed, analysisRevision: old, pendingNotification: "before-review" });
    queryBatch.mockResolvedValue(new Map([[purl, ["new", "returns", "reports", "quiet-return", "new"]]]));
    const event = sqs(["scan", { purls: ["pkg:npm/@example/tool@1?foo=bar", purl, "pkg:npm/no-version"] }]);

    expect(await analyze(event, dependencies)).toEqual({ batchItemFailures: [] });
    expect(queryBatch).toHaveBeenCalledExactlyOnceWith([purl]);
    expect(getVulnerability).toHaveBeenCalledExactlyOnceWith("new");
    expect(db.vulnerabilities.get("new")).toMatchObject({
      severity: "HIGH", cvssVectors: [cvssVector], cvssScore: 9.8, aliases: ["CVE-2026-0000"], published: old,
      references: [{ type: "ADVISORY", url: "https://example.test" }], fetchedAt: timestamp,
    });
    expect(await db.repository.getFinding("p1", { purl, vulnId: "gone" })).toMatchObject({ state: "resolved", updatedAt: timestamp });
    expect(await db.repository.getFinding("p1", { purl, vulnId: "returns" })).toMatchObject({
      state: "open", firstSeenAt: old, updatedAt: timestamp, severity: "LOW", cvssScore: 3.1, analysis: reviewedUnsuppressed,
    });
    expect(await db.repository.getFinding("p1", { purl, vulnId: "new" })).toMatchObject({
      state: "open", summary: "Example vulnerability", severity: "HIGH", cvssScore: 9.8, firstSeenAt: timestamp,
    });
    expect(await db.repository.getFinding("p1", { purl, vulnId: "reports" }))
      .toMatchObject({ state: "open", updatedAt: old, analysis: reviewed });
    expect(await db.repository.getFinding("p1", { purl, vulnId: "ignored" }))
      .toMatchObject({ state: "resolved", updatedAt: timestamp, analysis: reviewed });
    const reopened = await db.repository.getFinding("p1", { purl, vulnId: "quiet-return" });
    expect(reopened).toMatchObject({ state: "open", analysis: reviewed, analysisRevision: old });
    expect(reopened?.pendingNotification).toBeUndefined();
    expect(db.projects.get("p1")?.openFindingCount).toBe(2);
    expect(db.packages.get(purl)?.lastCheckedAt).toBe(timestamp);
    expect(notify).toHaveBeenCalledTimes(1);
    expect(notify.mock.calls[0]?.[1]).toContain(`p1 ${purl} returns LOW`);
    expect(notify.mock.calls[0]?.[1]).not.toContain(" gone ");
    expect(notify.mock.calls[0]?.[1]).not.toMatch(/^p1 .+ (reports|quiet-return|ignored) /m);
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

  it("retries a reopen that races with a suppression update without sending the old notification", async () => {
    const { db, notify, queryBatch, dependencies, addProject, store } = setup();
    await addProject("p1");
    db.vulnerabilities.set(cached.id, cached);
    store(cached.id, "resolved", { pendingNotification: "before-review" });
    queryBatch.mockResolvedValue(new Map([[purl, [cached.id]]]));
    const review = createAnalysisService(db.repository);
    const open = db.repository.openFinding;
    vi.spyOn(db.repository, "openFinding").mockImplementationOnce(async (finding, previous) => {
      await review.recordAnalysis("p1", finding, { suppressed: true }, "reviewer", now());
      return open(finding, previous);
    });
    const event = sqs(["scan", { purls: [purl] }]);
    expect(await analyze(event, dependencies)).toEqual({ batchItemFailures: [{ itemIdentifier: "scan" }] });
    expect(await analyze(event, dependencies)).toEqual({ batchItemFailures: [] });
    expect(await db.repository.getFinding("p1", { purl, vulnId: cached.id }))
      .toMatchObject({ state: "open", analysis: { suppressed: true } });
    expect(db.projects.get("p1")?.openFindingCount).toBe(0);
    expect(notify).not.toHaveBeenCalled();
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
