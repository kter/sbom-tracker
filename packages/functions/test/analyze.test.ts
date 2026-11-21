import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_ANALYSIS, SCORING_VERSION } from "@sbom-tracker/core";
import type { OsvClient } from "@sbom-tracker/core";
import type { Finding, Vulnerability } from "../src/repository.js";
import { createAnalysisService } from "../src/services/analysis.js";
import { analyze } from "../src/services/analyze.js";
import { createPortfolioService } from "../src/services/portfolio.js";
import { finding, memory, now, project, sqs, timestamp } from "./fakes.js";

const purl = "pkg:npm/%40example/tool@1";
const old = "2026-10-01T00:00:00.000Z";
const cvssVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
const cvssV4Vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:H/SI:H/SA:H";
const cached: Vulnerability = {
  id: "returns", modified: old, severity: "LOW", aliases: [], cvssVectors: [], cvssScore: 3.1, references: [], fetchedAt: old,
  scoringVersion: SCORING_VERSION,
};
const reviewed = { ...DEFAULT_ANALYSIS, state: "NOT_AFFECTED", details: "Reviewed", suppressed: true } as const;
const ghsa = "GHSA-v9pv-5gc8-w2m6";
const pysec = "PYSEC-2026-4339";
const cve = "CVE-2026-96639";
const affectedPackage = { purl: "pkg:npm/%40example/tool", name: "@example/tool", ecosystem: "npm" };
const fixEvents = (fixed: string) => [{ introduced: "0" }, { fixed }];
const affectedRanges = (fixed: string): Vulnerability["affectedRanges"] => [
  { ...affectedPackage, type: "SEMVER", events: fixEvents(fixed) },
];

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
    purl, projectId: "p1", vulnId, state, severity: "LOW", aliases: [], firstSeenAt: old, updatedAt: old, analysis: DEFAULT_ANALYSIS, ...overrides,
  });
  return { db, notify, queryBatch, getVulnerability, dependencies, addProject, store };
}

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => vi.restoreAllMocks());

describe("analyze", () => {
  it("emits one GHSA finding and notification per purl and keeps alias lookup working", async () => {
    const { db, notify, queryBatch, getVulnerability, dependencies, addProject } = setup();
    await addProject("p1");
    const secondPurl = "pkg:npm/other@1";
    await db.repository.writeComponents("p1", [{ key: secondPurl, purl: secondPurl, name: "other", licenses: [] }], []);
    getVulnerability.mockImplementation(async (id) => id === ghsa
      ? { id, modified: old, summary: "GHSA summary", database_specific: { severity: "CRITICAL" } }
      : { id, modified: old, aliases: [ghsa, cve] });
    queryBatch.mockResolvedValue(new Map([[purl, [pysec, ghsa, pysec]], [secondPurl, [pysec]]]));

    expect(await analyze(sqs(["scan", { purls: [purl, secondPurl] }]), dependencies)).toEqual({ batchItemFailures: [] });
    expect(await db.repository.findingsForPurl("p1", purl)).toMatchObject([{
      vulnId: ghsa, severity: "CRITICAL", summary: "GHSA summary", aliases: [cve, pysec],
    }]);
    expect(await db.repository.findingsForPurl("p1", secondPurl)).toMatchObject([{ vulnId: pysec, severity: "UNKNOWN" }]);
    expect(db.projects.get("p1")?.openFindingCount).toBe(2);
    expect(notify).toHaveBeenCalledExactlyOnceWith(
      "[SBOM Tracker] 2 new findings in p1 (1 critical, 1 unknown)",
      expect.stringContaining(`  CRITICAL      ${ghsa} (${cve})\n    ${purl}\n    GHSA summary\n\n  UNKNOWN       ${pysec} (${cve})\n    ${secondPurl}`),
    );
    expect(await db.repository.getVulnerability(pysec)).toMatchObject({ canonicalId: ghsa });
    const portfolio = createPortfolioService(db.repository);
    expect(await portfolio.listVulnerabilities({ q: pysec, limit: 20 })).toMatchObject({ items: [{ id: ghsa, aliases: [cve, pysec] }] });
    expect(await portfolio.listPortfolioFindings({ groupBy: "vulnerability", q: cve, limit: 20, offset: 0 }))
      .toMatchObject({ items: [{ vulnId: ghsa, aliases: [cve, pysec] }, { vulnId: pysec, aliases: [cve, ghsa] }] });
  });

  it.each([undefined, "2.0.0"])("prefers the canonical fix %s and falls back in canonical member order", async (canonicalFix) => {
    const { db, queryBatch, dependencies, addProject } = setup();
    await addProject("p1");
    for (const [id, fixed] of [[ghsa, canonicalFix], [pysec, "1.8.0"], [cve, "1.2.0"]] as const) {
      db.vulnerabilities.set(id, { ...cached, id, aliases: ["SHARED"], affectedRanges: fixed ? affectedRanges(fixed) : undefined });
    }
    queryBatch.mockResolvedValue(new Map([[purl, [cve, pysec, ghsa]]]));

    expect(await analyze(sqs(["scan", { purls: [purl] }]), dependencies)).toEqual({ batchItemFailures: [] });
    expect(await db.repository.findingsForPurl("p1", purl)).toMatchObject([{ vulnId: ghsa, fixedVersion: canonicalFix ?? "1.8.0" }]);
  });

  it("opens the GHSA as new when it joins a PYSEC-only finding and removes the old pending notification", async () => {
    const { db, notify, queryBatch, getVulnerability, dependencies, addProject } = setup();
    await addProject("p1");
    getVulnerability.mockImplementation(async (id) => ({ id, modified: old, aliases: [cve] }));
    queryBatch.mockResolvedValueOnce(new Map([[purl, [pysec]]])).mockResolvedValue(new Map([[purl, [pysec, ghsa]]]));
    notify.mockRejectedValueOnce(new Error("SNS unavailable"));
    const event = sqs(["scan", { purls: [purl] }]);
    expect(await analyze(event, dependencies)).toEqual({ batchItemFailures: [{ itemIdentifier: "scan" }] });
    expect(await db.repository.getFinding("p1", { purl, vulnId: pysec })).toMatchObject({ pendingNotification: "1" });
    expect(db.projects.get("p1")?.openFindingCount).toBe(1);
    expect((await db.repository.getVulnerability(pysec))?.canonicalId).toBeUndefined();

    expect(await analyze(event, dependencies)).toEqual({ batchItemFailures: [] });
    expect(await db.repository.findingsForPurl("p1", purl)).toMatchObject([{ vulnId: ghsa, state: "open", aliases: [cve, pysec] }]);
    expect(db.projects.get("p1")?.openFindingCount).toBe(1);
    expect(notify.mock.calls).toEqual([
      ["[SBOM Tracker] 1 new finding in p1 (1 unknown)", expect.stringContaining(`  UNKNOWN       ${pysec} (${cve})\n    ${purl}`)],
      ["[SBOM Tracker] 1 new finding in p1 (1 unknown)", expect.stringContaining(`  UNKNOWN       ${ghsa} (${cve})\n    ${purl}`)],
    ]);
    expect(await db.repository.listAuditTrail("p1", { purl, vulnId: ghsa })).toEqual([]);
    expect(await analyze(event, dependencies)).toEqual({ batchItemFailures: [] });
    expect(notify).toHaveBeenCalledTimes(2);
  });

  it.each(["open", "resolved"] as const)("carries all analysis and audit entries from a %s alias", async (state) => {
    const { db, notify, queryBatch, dependencies, addProject, store } = setup();
    await addProject("p1");
    store(pysec, state);
    const key = { purl, vulnId: pysec };
    const canonical = { purl, vulnId: ghsa };
    const review = createAnalysisService(db.repository);
    const { finding: previous, trail } = await review.recordAnalysis("p1", key, {
      analysisState: "NOT_AFFECTED", analysisJustification: "CODE_NOT_PRESENT", analysisResponse: "UPDATE",
      analysisDetails: "Reviewed", suppressed: true, comment: "Reviewed one day earlier",
    }, "reviewer", new Date(old));
    queryBatch.mockResolvedValue(new Map([[purl, [pysec, ghsa]]]));

    expect(await analyze(sqs(["scan", { purls: [purl] }]), dependencies)).toEqual({ batchItemFailures: [] });
    expect(await db.repository.getFinding("p1", key)).toBeUndefined();
    expect(await db.repository.listAuditTrail("p1", key)).toEqual([]);
    expect(await review.getAnalysis("p1", canonical)).toMatchObject({
      finding: { state: "open", analysis: previous.analysis },
      trail: [...trail, { timestamp, commenter: "system", comment: `Merged from ${pysec} (alias of ${ghsa})` }],
    });
    expect(db.projects.get("p1")?.openFindingCount).toBe(0);
    expect(notify).not.toHaveBeenCalled();
  });

  it.each([true, false])("keeps the canonical analysis and discards the alias trail when canonical is suppressed=%s", async (suppressed) => {
    const { db, notify, queryBatch, dependencies, addProject, store } = setup();
    await addProject("p1");
    store(ghsa, "open");
    store(pysec, "open");
    const key = { purl, vulnId: pysec };
    const canonical = { purl, vulnId: ghsa };
    const review = createAnalysisService(db.repository);
    const { finding: previous, trail } = await review.recordAnalysis("p1", canonical, {
      analysisState: "IN_TRIAGE", suppressed,
    }, "canonical reviewer", new Date(old));
    await review.recordAnalysis("p1", key, { analysisState: "EXPLOITABLE", comment: "Old analysis" }, "alias reviewer", new Date(old));
    queryBatch.mockResolvedValue(new Map([[purl, [pysec, ghsa]]]));

    expect(await analyze(sqs(["scan", { purls: [purl] }]), dependencies)).toEqual({ batchItemFailures: [] });
    expect(await db.repository.getFinding("p1", key)).toBeUndefined();
    expect(await db.repository.listAuditTrail("p1", key)).toEqual([]);
    expect(await review.getAnalysis("p1", canonical)).toMatchObject({
      finding: { analysis: previous.analysis },
      trail: [...trail, { timestamp, commenter: "system", comment: `Alias ${pysec} merged; its analysis was not carried over` }],
    });
    expect(db.projects.get("p1")?.openFindingCount).toBe(suppressed ? 0 : 1);
    expect(notify).not.toHaveBeenCalled();
  });

  it("copies an audit-only alias and updates an existing canonical finding using scored and summarized members", async () => {
    const { db, queryBatch, dependencies, addProject, store } = setup();
    await addProject("p1");
    store(ghsa, "open");
    store(pysec, "resolved");
    const review = createAnalysisService(db.repository);
    const { trail } = await review.recordAnalysis("p1", { purl, vulnId: pysec }, { comment: "Old note" }, "reviewer", new Date(old));
    for (const [id, fields] of [
      [ghsa, { severity: "UNKNOWN", cvssScore: undefined }],
      [pysec, { severity: "HIGH", cvssScore: 7, summary: "First member summary" }],
      [cve, { severity: "CRITICAL", cvssScore: 7, summary: "Higher severity summary" }],
      ["OSV-3", { severity: "CRITICAL", cvssScore: 6 }],
    ] as const) db.vulnerabilities.set(id, { ...cached, id, ...fields, aliases: ["SHARED"] });
    queryBatch.mockResolvedValue(new Map([[purl, ["OSV-3", cve, pysec, ghsa]]]));

    expect(await analyze(sqs(["scan", { purls: [purl] }]), dependencies)).toEqual({ batchItemFailures: [] });
    expect(await review.getAnalysis("p1", { purl, vulnId: ghsa })).toMatchObject({
      finding: { severity: "CRITICAL", cvssScore: 7, summary: "First member summary", aliases: [cve, "OSV-3", pysec, "SHARED"] },
      trail: [...trail, { commenter: "system" }],
    });
    expect(db.projects.get("p1")?.openFindingCount).toBe(1);
  });

  it("adds, resolves and reopens findings, preserves suppression and reuses the cache", async () => {
    const { db, notify, queryBatch, getVulnerability, dependencies, addProject, store } = setup();
    await addProject("p1");
    await addProject("p2");
    db.vulnerabilities.set(cached.id, { ...cached, affectedRanges: affectedRanges("1.5.0") });
    getVulnerability.mockResolvedValueOnce({
      id: "new", summary: "Example vulnerability", published: old, modified: timestamp, severity: [{ score: cvssVector }],
      aliases: ["CVE-2026-0000"], references: [{ type: "ADVISORY", url: "https://example.test" }],
      database_specific: { severity: "HIGH" },
      affected: [{ package: affectedPackage, ranges: [{ type: "SEMVER", events: fixEvents("1.2.6") }], versions: ["1"] }],
    });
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
      severity: "HIGH", cvssVectors: [cvssVector], cvssScore: 9.8, cvssV3Score: 9.8, scoringVersion: SCORING_VERSION,
      aliases: ["CVE-2026-0000"], published: old,
      references: [{ type: "ADVISORY", url: "https://example.test" }], fetchedAt: timestamp,
      affectedRanges: affectedRanges("1.2.6"),
    });
    expect(db.vulnerabilities.get("new")).not.toHaveProperty("affected");
    expect(await db.repository.getFinding("p1", { purl, vulnId: "gone" })).toMatchObject({ state: "resolved", updatedAt: timestamp });
    expect(await db.repository.getFinding("p1", { purl, vulnId: "returns" })).toMatchObject({
      state: "open", firstSeenAt: old, updatedAt: timestamp, severity: "LOW", cvssScore: 3.1, analysis: reviewedUnsuppressed,
      fixedVersion: "1.5.0",
    });
    expect(await db.repository.getFinding("p1", { purl, vulnId: "new" })).toMatchObject({
      state: "open", summary: "Example vulnerability", severity: "HIGH", cvssScore: 9.8, firstSeenAt: timestamp, fixedVersion: "1.2.6",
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
    const p1Body = notify.mock.calls[0]?.[1].split("\n\np2 - ")[0];
    expect(p1Body).toContain(`  LOW      3.1  returns  [reopened]\n    ${purl}\n    Fixed in: 1.5.0`);
    expect(p1Body).toContain(`    ${purl}\n    Fixed in: 1.2.6\n    Example vulnerability`);
    expect(p1Body).not.toMatch(/^  \w+ +(?:\d\.\d +)?(?:gone|reports|quiet-return|ignored)\b/m);
    expect(await analyze(event, dependencies)).toEqual({ batchItemFailures: [] });
    expect(notify).toHaveBeenCalledTimes(1);
  });

  it("uses the stored score when a concurrent cache write wins", async () => {
    const { db, queryBatch, dependencies, addProject, store } = setup();
    await addProject("p1");
    db.vulnerabilities.set(cached.id, { ...cached, scoringVersion: 1 });
    store(cached.id, "open");
    queryBatch.mockResolvedValue(new Map([[purl, [cached.id]]]));
    vi.spyOn(db.repository, "cacheVulnerability").mockImplementationOnce(async () => {
      db.vulnerabilities.set(cached.id, { ...cached, severity: "MEDIUM", cvssScore: 6.2, cvssV4Score: 6.2, affectedRanges: affectedRanges("2") });
      return false;
    });

    expect(await analyze(sqs(["scan", { purls: [purl] }]), dependencies)).toEqual({ batchItemFailures: [] });
    expect(await db.repository.getFinding("p1", { purl, vulnId: cached.id }))
      .toMatchObject({ severity: "MEDIUM", cvssScore: 6.2, fixedVersion: "2" });
  });

  it.each([undefined, "pending"])("refreshes v2 and adds the fix to an unchanged open finding with notification token %s", async (pendingNotification) => {
    const { db, notify, queryBatch, getVulnerability, dependencies, addProject } = setup();
    await addProject("p1");
    db.vulnerabilities.set(cached.id, { ...cached, cvssScore: undefined, scoringVersion: 2 });
    const open = finding({ purl, vulnId: cached.id, severity: "LOW", pendingNotification });
    db.storeFinding(open);
    queryBatch.mockResolvedValue(new Map([[purl, [open.vulnId]]]));
    getVulnerability.mockResolvedValue({
      id: cached.id, modified: old, database_specific: { severity: "LOW" },
      affected: [{ package: affectedPackage, ranges: [{ type: "SEMVER", events: fixEvents("2.0.0") }] }],
    });
    const update = vi.spyOn(db.repository, "updateFindingDetails");
    const event = sqs(["scan", { purls: [purl] }]);

    expect(await analyze(event, dependencies)).toEqual({ batchItemFailures: [] });
    expect(getVulnerability).toHaveBeenCalledExactlyOnceWith(cached.id);
    expect(db.vulnerabilities.get(cached.id)).toMatchObject({
      modified: old, scoringVersion: 3, affectedRanges: affectedRanges("2.0.0"),
    });
    expect(update).toHaveBeenCalledExactlyOnceWith(open, {
      severity: "LOW", cvssScore: undefined, summary: undefined, aliases: [], fixedVersion: "2.0.0",
    });
    expect(await db.repository.getFinding("p1", open)).toEqual({ ...open, fixedVersion: "2.0.0", pendingNotification: undefined });
    expect(db.projects.get("p1")?.openFindingCount).toBe(1);
    if (pendingNotification) {
      expect(notify).toHaveBeenCalledExactlyOnceWith(expect.any(String), expect.stringContaining(`    ${purl}\n    Fixed in: 2.0.0`));
    } else {
      expect(notify).not.toHaveBeenCalled();
    }
    expect(await analyze(event, dependencies)).toEqual({ batchItemFailures: [] });
    expect(update).toHaveBeenCalledTimes(1);
    expect(notify).toHaveBeenCalledTimes(pendingNotification ? 1 : 0);
  });

  it.each([1, undefined])("refreshes a cache entry with scoring version %s at the same OSV revision", async (scoringVersion) => {
    const { db, notify, queryBatch, getVulnerability, dependencies, addProject } = setup();
    await addProject("p1");
    const { scoringVersion: _, ...legacy } = cached;
    db.vulnerabilities.set(cached.id, {
      ...legacy, cvssVectors: [cvssVector, cvssV4Vector], cvssScore: 9.8,
      ...(scoringVersion === undefined ? {} : { scoringVersion }),
    });
    getVulnerability.mockResolvedValue({
      id: cached.id, modified: old,
      severity: [{ score: cvssVector }, { score: cvssV4Vector }], database_specific: { severity: "MODERATE" },
    });
    queryBatch.mockResolvedValue(new Map([[purl, [cached.id]]]));
    const original = finding({
      purl, vulnId: cached.id, severity: "CRITICAL", cvssScore: 9.8, summary: "Existing summary",
      firstSeenAt: old, updatedAt: old, analysis: { ...reviewed, suppressed: false }, analysisRevision: old,
    });
    db.storeFinding(original);
    const cacheWrite = vi.spyOn(db.repository, "cacheVulnerability");
    const scoreUpdate = vi.spyOn(db.repository, "updateFindingDetails");
    const event = sqs(["scan", { purls: [purl] }]);

    expect(await analyze(event, dependencies)).toEqual({ batchItemFailures: [] });
    expect(getVulnerability).toHaveBeenCalledExactlyOnceWith(cached.id);
    expect(cacheWrite).toHaveBeenCalledTimes(1);
    expect(db.vulnerabilities.get(cached.id)).toMatchObject({
      modified: old, fetchedAt: timestamp, severity: "MEDIUM", cvssScore: 7.9,
      cvssV3Score: 9.8, cvssV4Score: 7.9, scoringVersion: SCORING_VERSION,
    });
    expect(scoreUpdate).toHaveBeenCalledExactlyOnceWith(original, {
      severity: "MEDIUM", cvssScore: 7.9, summary: undefined, aliases: [], fixedVersion: undefined,
    });
    const { summary: _summary, ...withoutSummary } = original;
    expect(await db.repository.getFinding("p1", original)).toEqual({ ...withoutSummary, severity: "MEDIUM", cvssScore: 7.9 });
    expect(db.projects.get("p1")?.openFindingCount).toBe(1);
    expect(notify).not.toHaveBeenCalled();

    expect(await analyze(event, dependencies)).toEqual({ batchItemFailures: [] });
    expect(getVulnerability).toHaveBeenCalledTimes(1);
    expect(cacheWrite).toHaveBeenCalledTimes(1);
    expect(scoreUpdate).toHaveBeenCalledTimes(1);
    expect(notify).not.toHaveBeenCalled();
  });

  it("uses a current cache entry to update open findings and leaves resolved findings alone", async () => {
    const { db, notify, queryBatch, getVulnerability, dependencies, addProject } = setup();
    await addProject("p1");
    db.vulnerabilities.set("OSV-1", { ...cached, id: "OSV-1", cvssScore: undefined });
    const open = finding({ purl, severity: "LOW", cvssScore: 7.8, fixedVersion: "2", analysis: reviewed, pendingNotification: "pending" });
    const resolved = finding({ purl, vulnId: "resolved", state: "resolved", cvssScore: 9.1 });
    db.storeFinding(open);
    db.storeFinding(resolved);
    queryBatch.mockResolvedValue(new Map([[purl, [open.vulnId]]]));
    const cacheWrite = vi.spyOn(db.repository, "cacheVulnerability");
    const scoreUpdate = vi.spyOn(db.repository, "updateFindingDetails");

    expect(await analyze(sqs(["scan", { purls: [purl] }]), dependencies)).toEqual({ batchItemFailures: [] });
    expect(getVulnerability).not.toHaveBeenCalled();
    expect(cacheWrite).not.toHaveBeenCalled();
    expect(scoreUpdate).toHaveBeenCalledExactlyOnceWith(open, {
      severity: "LOW", cvssScore: undefined, summary: undefined, aliases: [], fixedVersion: undefined,
    });
    const { cvssScore: _, fixedVersion: _fixedVersion, ...withoutDetails } = open;
    expect(await db.repository.getFinding("p1", open)).toEqual(withoutDetails);
    expect(await db.repository.getFinding("p1", resolved)).toEqual(resolved);
    expect(db.projects.get("p1")?.openFindingCount).toBe(0);
    expect(notify).not.toHaveBeenCalled();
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
    expect(subject).toBe("[SBOM Tracker] 53 new findings in 52 projects (53 high)");
    expect(message.match(/^  HIGH /gm)).toHaveLength(50);
    expect(message).toContain(`project-0 - 2 findings (showing 1)\n\n  HIGH     9.8  new (CVE-2026-0000)\n    ${purl}`);
    expect(message).toContain("...and 3 more findings. See the project pages above.");
  });

  it("includes project metadata and UI links and still sends when a project lookup throws", async () => {
    const { db, notify, queryBatch, getVulnerability, dependencies, addProject } = setup();
    const webUrl = "https://app.example.test";
    await addProject("p1");
    await addProject("p2");
    db.projects.set("p1", { ...project("p1"), name: "whiskey", version: "1.0" });
    getVulnerability.mockImplementation(async (id) => ({ id, modified: old, database_specific: { severity: "HIGH" } }));
    queryBatch.mockResolvedValue(new Map([[purl, ["OSV-1", "OSV-2"]]]));
    const getProject = vi.spyOn(db.repository, "getProject").mockImplementation(async (id) => {
      if (id === "p2") throw new Error("Project lookup failed");
      return db.projects.get(id);
    });

    expect(await analyze(sqs(["scan", { purls: [purl] }]), { ...dependencies, webUrl })).toEqual({ batchItemFailures: [] });
    expect(getProject.mock.calls).toEqual([["p1"], ["p2"]]);
    expect(notify).toHaveBeenCalledExactlyOnceWith(
      "[SBOM Tracker] 4 new findings in 2 projects (4 high)", expect.any(String),
    );
    const body = notify.mock.calls[0]?.[1];
    expect(body).toContain(`whiskey (version 1.0) - 2 findings\n${webUrl}/projects/p1`);
    expect(body).toContain(`p2 - 2 findings\n${webUrl}/projects/p2`);
    expect(body).toContain(`${webUrl}/vulns/OSV-1`);
    expect(body).toContain(`${webUrl}/audit`);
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
