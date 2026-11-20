import { DEFAULT_ANALYSIS } from "@sbom-tracker/core";
import { describe, expect, it, vi } from "vitest";
import { Conflict, NotFound } from "../src/errors.js";
import { createAnalysisService } from "../src/services/analysis.js";
import { finding, memory, now, project } from "./fakes.js";

const reviewer = "reviewer@example.test";

function setup(state: "open" | "resolved" = "open") {
  const db = memory();
  const owner = project();
  const value = finding({
    state, pendingNotification: "internal", cvssScore: 7.8,
    analysis: { ...DEFAULT_ANALYSIS, justification: "REQUIRES_CONFIGURATION", details: "Original details" },
  });
  db.projects.set(owner.id, owner);
  db.storeFinding(value);
  return { db, owner, value, service: createAnalysisService(db.repository) };
}

describe("analysis service", () => {
  it("records only changed fields and a user comment, then clears details and unsuppresses", async () => {
    const { db, owner, value, service } = setup();
    const write = vi.spyOn(db.repository, "writeAnalysis");
    expect(owner.openFindingCount).toBe(1);
    const initial = await service.getAnalysis(owner.id, value);
    expect(initial).toMatchObject({ finding: { analysis: value.analysis, cvssScore: 7.8 }, trail: [] });
    expect(initial.finding).not.toHaveProperty("pendingNotification");

    const changed = await service.recordAnalysis(owner.id, value, {
      analysisState: "IN_TRIAGE", suppressed: true, analysisDetails: "Waiting for a review", comment: "User comment",
    }, reviewer, now());
    expect(changed.finding.analysis).toEqual({
      state: "IN_TRIAGE", justification: "REQUIRES_CONFIGURATION", response: "NOT_SET",
      details: "Waiting for a review", suppressed: true,
    });
    expect(changed.trail).toEqual([
      "Analysis: NOT_SET → IN_TRIAGE", "Details: Waiting for a review", "Suppressed", "User comment",
    ].map((comment) => ({ timestamp: now().toISOString(), commenter: reviewer, comment })));
    expect(owner.openFindingCount).toBe(0);
    expect(changed.finding).not.toHaveProperty("analysisRevision");

    const unchanged = await service.recordAnalysis(owner.id, value, { analysisState: "IN_TRIAGE", comment: "" }, reviewer, now());
    expect(unchanged).toEqual(changed);
    expect(write).toHaveBeenCalledTimes(1);
    const cleared = await service.recordAnalysis(owner.id, value, { analysisDetails: "", suppressed: false }, reviewer, now());
    expect(cleared.finding.analysis).toEqual({
      state: "IN_TRIAGE", justification: "REQUIRES_CONFIGURATION", response: "NOT_SET", suppressed: false,
    });
    expect(cleared.trail.slice(0, 4)).toEqual(changed.trail);
    expect(cleared.trail.slice(4).map(({ comment }) => comment)).toEqual(["Details: (None)", "Unsuppressed"]);
    expect(cleared.trail[4]!.timestamp > changed.trail[0]!.timestamp).toBe(true);
    expect(owner.openFindingCount).toBe(1);
    expect(await service.getAnalysis(owner.id, value)).toEqual(cleared);
  });

  it("records analysis and comment-only updates on a resolved finding without changing the count", async () => {
    const { owner, value, service } = setup("resolved");
    const result = await service.recordAnalysis(owner.id, value, {
      analysisJustification: "CODE_NOT_PRESENT", analysisResponse: "UPDATE", suppressed: true,
    }, reviewer, now());
    expect(result.finding).toMatchObject({
      state: "resolved", analysis: { justification: "CODE_NOT_PRESENT", response: "UPDATE", suppressed: true },
    });
    const commented = await service.recordAnalysis(owner.id, value, { comment: "Still resolved" }, reviewer, now());
    expect(commented.finding.analysis).toEqual(result.finding.analysis);
    expect(commented.trail.map(({ comment }) => comment)).toEqual([
      "Justification: REQUIRES_CONFIGURATION → CODE_NOT_PRESENT", "Vendor Response: NOT_SET → UPDATE", "Suppressed", "Still resolved",
    ]);
    expect(owner.openFindingCount).toBe(0);
  });

  it("re-reads after an optimistic conflict and preserves omitted fields from the winning update", async () => {
    const { db, owner, value, service } = setup();
    const originalWrite = db.repository.writeAnalysis;
    const write = vi.spyOn(db.repository, "writeAnalysis").mockImplementationOnce(async (current, analysis, audit) => {
      expect(await originalWrite(current, { ...current.analysis, state: "FALSE_POSITIVE", suppressed: true }, {
        timestamp: audit.timestamp, commenter: "concurrent",
        comments: ["Analysis: NOT_SET → FALSE_POSITIVE", "Suppressed"],
      })).toBe(true);
      return originalWrite(current, analysis, audit);
    });
    const result = await service.recordAnalysis(owner.id, value, { analysisResponse: "UPDATE", comment: "Checked" }, reviewer, now());
    expect(write).toHaveBeenCalledTimes(2);
    expect(result.finding.analysis).toMatchObject({
      state: "FALSE_POSITIVE", response: "UPDATE", justification: "REQUIRES_CONFIGURATION", suppressed: true,
    });
    expect(result.trail.map(({ comment, commenter }) => [comment, commenter])).toEqual([
      ["Analysis: NOT_SET → FALSE_POSITIVE", "concurrent"], ["Suppressed", "concurrent"],
      ["Vendor Response: NOT_SET → UPDATE", reviewer], ["Checked", reviewer],
    ]);
    expect(owner.openFindingCount).toBe(0);
  });

  it("fails after three retries and reports missing findings", async () => {
    const { db, owner, value, service } = setup();
    const write = vi.spyOn(db.repository, "writeAnalysis").mockResolvedValue(false);
    await expect(service.recordAnalysis(owner.id, value, { comment: "Retry" }, reviewer, now())).rejects.toBeInstanceOf(Conflict);
    expect(write).toHaveBeenCalledTimes(4);
    await expect(service.getAnalysis("missing", value)).rejects.toBeInstanceOf(NotFound);
    await expect(service.recordAnalysis("missing", value, {}, reviewer, now())).rejects.toBeInstanceOf(NotFound);
    expect((await service.getAnalysis(owner.id, value)).trail).toEqual([]);
  });
});
