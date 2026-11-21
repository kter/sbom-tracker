import { DEFAULT_ANALYSIS, SCORING_VERSION } from "@sbom-tracker/core";
import { describe, expect, it, vi } from "vitest";
import { BadRequest, NotFound } from "../src/errors.js";
import type { Vulnerability } from "../src/repository.js";
import { createPortfolioService } from "../src/services/portfolio.js";
import { finding, memory, project, timestamp } from "./fakes.js";

const old = "2026-10-01T00:00:00.000Z";
const newer = "2026-11-20T00:00:00.000Z";
const npm = "pkg:npm/%40scope/library@1";
const pypi = "pkg:pypi/library@2";
const maven = "pkg:maven/org.example/library";
const cached = (id: string, overrides: Partial<Vulnerability> = {}): Vulnerability => ({
  id, severity: "HIGH", modified: timestamp, fetchedAt: timestamp, aliases: [], cvssVectors: [], references: [],
  scoringVersion: SCORING_VERSION, ...overrides,
});

describe("portfolio components", () => {
  it("fills search pages across non-matches and resumes at the correct token", async () => {
    const db = memory();
    for (const purl of ["pkg:npm/skipped@1", npm, "pkg:npm/another@1", pypi, maven]) await db.repository.ensurePackage(purl);
    await db.repository.markPackageChecked(npm, timestamp);
    const list = vi.spyOn(db.repository, "listPackages");
    const portfolio = createPortfolioService(db.repository);

    const first = await portfolio.listComponents({ q: "LiBrArY", limit: 2 });
    expect(first).toEqual({ items: [
      { purl: npm, type: "npm", namespace: "@scope", name: "library", version: "1", lastCheckedAt: timestamp },
      { purl: pypi, type: "pypi", name: "library", version: "2" },
    ], nextToken: "4" });
    expect(list.mock.calls).toEqual([
      [undefined, { limit: 2, nextToken: undefined }], [undefined, { limit: 1, nextToken: "2" }],
      [undefined, { limit: 1, nextToken: "3" }],
    ]);
    expect(await portfolio.listComponents({ q: "library", limit: 2, nextToken: first.nextToken })).toEqual({
      items: [{ purl: maven, type: "maven", namespace: "org.example", name: "library" }],
    });
  });

  it("normalizes detail lookups and deduplicates cached vulnerabilities across projects", async () => {
    const db = memory();
    const portfolio = createPortfolioService(db.repository);
    await expect(portfolio.getComponent("invalid")).rejects.toBeInstanceOf(BadRequest);
    await expect(portfolio.getComponent(npm)).rejects.toBeInstanceOf(NotFound);
    await db.repository.ensurePackage(npm);
    db.projects.set("p1", { ...project(), name: "Application", version: "1" });
    db.projects.set("p2", { ...project("p2"), name: "Worker", version: "2" });
    for (const id of ["p1", "p2", "stale"]) {
      await db.repository.writeComponents(id, [{ key: npm, purl: npm, name: "library", licenses: [] }], []);
    }
    db.storeFinding(finding({ purl: npm, state: "resolved", fixedVersion: "3" }));
    db.storeFinding(finding({ purl: npm, projectId: "p2", fixedVersion: "2" }));
    db.storeFinding(finding({ purl: npm, projectId: "p2", vulnId: "OSV-2", state: "resolved" }));
    db.storeFinding(finding({ purl: pypi, vulnId: "OSV-3" }));
    db.vulnerabilities.set("OSV-1", cached("OSV-1", { summary: "From the cache", severity: "CRITICAL" }));
    db.vulnerabilities.set("OSV-2", cached("OSV-2", { severity: "LOW" }));
    const result = await portfolio.getComponent("pkg:npm/@Scope/Library@1?arch=x86#src");
    expect(result).toEqual({
      purl: npm, type: "npm", namespace: "@scope", name: "library", version: "1",
      projects: [{ id: "p1", name: "Application", version: "1" }, { id: "p2", name: "Worker", version: "2" }],
      vulnerabilities: [
        { id: "OSV-1", severity: "CRITICAL", summary: "From the cache", fixedVersion: "2" },
        { id: "OSV-2", severity: "LOW" },
      ],
    });
  });
});

describe("portfolio vulnerabilities", () => {
  it("searches IDs, aliases and summaries and enriches only matches in publication order", async () => {
    const db = memory();
    const portfolio = createPortfolioService(db.repository);
    for (const value of [
      cached("excluded", { modified: newer }),
      cached("OSV-1", { aliases: ["CVE-NEEDLE"], cvssScore: 7.8 }),
      cached("needle-low", { severity: "LOW" }),
      cached("OSV-2", { modified: newer, published: old, summary: "A NeEdLe in the summary" }),
      cached("needle-id", { modified: old, published: "2026-01-01T00:00:00.000Z" }),
    ]) db.vulnerabilities.set(value.id, value);
    db.storeFinding(finding());
    db.storeFinding(finding({ purl: npm }));
    db.storeFinding(finding({ projectId: "p2" }));
    db.storeFinding(finding({ projectId: "p3", state: "resolved" }));
    const count = vi.spyOn(db.repository, "projectsForVulnerability");

    const first = await portfolio.listVulnerabilities({ q: "NeEdLe", severity: "HIGH", limit: 2 });
    expect(first.items).toMatchObject([
      { id: "OSV-1", cvssScore: 7.8, affectedProjectCount: 2 }, { id: "OSV-2", affectedProjectCount: 0 },
    ]);
    expect(first.nextToken).toBe("4");
    const second = await portfolio.listVulnerabilities({ q: "needle", severity: "HIGH", limit: 2, nextToken: first.nextToken });
    expect(second.items.map(({ id }) => id)).toEqual(["needle-id"]);
    expect(second.nextToken).toBeUndefined();
    expect(count.mock.calls).toEqual([["OSV-1"], ["OSV-2"], ["needle-id"]]);
  });

  it("looks up affected projects at a concurrency of at most ten", async () => {
    const db = memory();
    for (let i = 0; i < 25; i++) db.vulnerabilities.set(String(i), cached(String(i)));
    let active = 0;
    let peak = 0;
    vi.spyOn(db.repository, "projectsForVulnerability").mockImplementation(async () => {
      peak = Math.max(peak, ++active);
      await Promise.resolve();
      active--;
      return [];
    });
    expect((await createPortfolioService(db.repository).listVulnerabilities({ limit: 25 })).items).toHaveLength(25);
    expect(peak).toBe(10);
  });
});

describe("portfolio findings", () => {
  function setup() {
    const db = memory();
    db.projects.set("p1", { ...project(), name: "Application", version: "1" });
    db.projects.set("p2", { ...project("p2"), name: "Worker", version: "2" });
    const suppress = { ...DEFAULT_ANALYSIS, state: "FALSE_POSITIVE", suppressed: true } as const;
    for (const value of [
      finding({ vulnId: "missing-score", firstSeenAt: newer }),
      finding({ vulnId: "recent", cvssScore: 7.8, firstSeenAt: newer }),
      finding({ vulnId: "historic", cvssScore: 7.8, firstSeenAt: old }),
      finding({ vulnId: "critical", severity: "CRITICAL" }),
      finding({ vulnId: "repeat", cvssScore: 8.1, purl: npm, summary: "Remote issue", pendingNotification: "internal" }),
      finding({ vulnId: "repeat", cvssScore: 8.1, purl: pypi }),
      finding({ vulnId: "repeat", cvssScore: 8.1, projectId: "p2", analysis: suppress }),
      finding({ vulnId: "single", cvssScore: 8.1, firstSeenAt: newer }),
      finding({ vulnId: "resolved", state: "resolved", severity: "LOW", projectId: "p2", analysis: suppress }),
      finding({ vulnId: "unrated", state: "resolved", severity: "UNKNOWN" }),
    ]) db.storeFinding(value);
    return { db, portfolio: createPortfolioService(db.repository) };
  }

  it("defaults to open unsuppressed findings and sorts by severity, score and recency before slicing", async () => {
    const { portfolio } = setup();
    const all = await portfolio.listPortfolioFindings({ limit: 20, offset: 0 });
    expect(all.items.map(({ vulnId }) => vulnId)).toEqual(["critical", "single", "repeat", "repeat", "recent", "historic", "missing-score"]);
    const sliced = await portfolio.listPortfolioFindings({ limit: 2, offset: 2 });
    expect(sliced).toMatchObject({ total: 7, items: [
      { vulnId: "repeat", projectName: "Application", projectVersion: "1", findingId: expect.any(String) },
      { vulnId: "repeat" },
    ] });
    expect(sliced.items[0]).not.toHaveProperty("pendingNotification");
    expect((await portfolio.listPortfolioFindings({ limit: 7, offset: 8 }))).toEqual({ items: [], total: 7 });
  });

  it("combines filters and searches over all four fields", async () => {
    const { portfolio } = setup();
    const query = { limit: 20, offset: 0 } as const;
    expect(await portfolio.listPortfolioFindings({
      ...query, state: "resolved", suppressed: "true", severity: "LOW", analysisState: "FALSE_POSITIVE", q: "WoRkEr",
    })).toMatchObject({ total: 1, items: [{ vulnId: "resolved", projectName: "Worker", projectVersion: "2" }] });
    expect((await portfolio.listPortfolioFindings({ ...query, suppressed: "true", q: "repeat" })).total).toBe(1);
    expect((await portfolio.listPortfolioFindings({ ...query, q: "%40SCOPE" })).total).toBe(1);
    expect((await portfolio.listPortfolioFindings({ ...query, q: "remote ISSUE" })).total).toBe(1);
  });

  it("groups filtered findings, counts distinct projects, and slices after sorting groups", async () => {
    const { portfolio } = setup();
    const options = { groupBy: "vulnerability", state: "all", suppressed: "all", limit: 2, offset: 1 } as const;
    const groups = await portfolio.listPortfolioFindings(options);
    expect(groups).toEqual({ total: 8, items: [
      {
        vulnId: "repeat", severity: "HIGH", cvssScore: 8.1, summary: "Remote issue",
        projectCount: 2, suppressedCount: 1, findingCount: 3, aliases: [],
      },
      { vulnId: "single", severity: "HIGH", cvssScore: 8.1, projectCount: 1, suppressedCount: 0, findingCount: 1, aliases: [] },
    ] });
    expect(await portfolio.listPortfolioFindings({ ...options, q: "repeat", suppressed: "false", offset: 0 }))
      .toMatchObject({ total: 1, items: [{ vulnId: "repeat", projectCount: 1, suppressedCount: 0, findingCount: 2 }] });
  });

  it("loads at most five projects' findings at once", async () => {
    const db = memory();
    for (let i = 0; i < 12; i++) db.projects.set(String(i), project(String(i)));
    let active = 0;
    let peak = 0;
    vi.spyOn(db.repository, "listFindings").mockImplementation(async () => {
      peak = Math.max(peak, ++active);
      await Promise.resolve();
      active--;
      return { items: [] };
    });
    expect(await createPortfolioService(db.repository).listPortfolioFindings({ limit: 50, offset: 0 }))
      .toEqual({ items: [], total: 0 });
    expect(peak).toBe(5);
  });
});
