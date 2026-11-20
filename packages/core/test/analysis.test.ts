import { describe, expect, it } from "vitest";
import {
  ANALYSIS_JUSTIFICATIONS, ANALYSIS_RESPONSES, ANALYSIS_STATES, DEFAULT_ANALYSIS, analysisChangeComments,
  isAnalysisJustification, isAnalysisResponse, isAnalysisState,
} from "../src/index.js";
import type { Analysis } from "../src/index.js";

describe("analysis", () => {
  it("validates each analysis enum and exposes the default analysis", () => {
    expect(ANALYSIS_STATES.every(isAnalysisState)).toBe(true);
    expect(ANALYSIS_JUSTIFICATIONS.every(isAnalysisJustification)).toBe(true);
    expect(ANALYSIS_RESPONSES.every(isAnalysisResponse)).toBe(true);
    for (const value of [null, undefined, 1, [], "open", "not_set"]) {
      expect(isAnalysisState(value)).toBe(false);
      expect(isAnalysisJustification(value)).toBe(false);
      expect(isAnalysisResponse(value)).toBe(false);
    }
    expect(isAnalysisState("UPDATE")).toBe(false);
    expect(isAnalysisResponse("EXPLOITABLE")).toBe(false);
    expect(isAnalysisJustification("FALSE_POSITIVE")).toBe(false);
    expect(DEFAULT_ANALYSIS).toEqual({ state: "NOT_SET", justification: "NOT_SET", response: "NOT_SET", suppressed: false });
  });

  it("formats only changed fields in upstream order", () => {
    const updated: Analysis = {
      state: "NOT_AFFECTED", justification: "CODE_NOT_REACHABLE", response: "WORKAROUND_AVAILABLE",
      details: "The project never calls this function.", suppressed: true,
    };
    expect(analysisChangeComments(DEFAULT_ANALYSIS, updated)).toEqual([
      "Analysis: NOT_SET → NOT_AFFECTED", "Justification: NOT_SET → CODE_NOT_REACHABLE",
      "Vendor Response: NOT_SET → WORKAROUND_AVAILABLE", "Details: The project never calls this function.", "Suppressed",
    ]);
    expect(analysisChangeComments(updated, { ...updated, details: undefined, suppressed: false }))
      .toEqual(["Details: (None)", "Unsuppressed"]);
    expect(analysisChangeComments(updated, { ...updated })).toEqual([]);
  });
});
