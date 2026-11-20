import { describe, expect, it } from "vitest";
import { DEFAULT_ANALYSIS } from "../../core/src/analysis";
import { changedAnalysis, enumLabel } from "../src/analysis";

describe("enumLabel", () => {
  it.each([
    ["FALSE_POSITIVE", "False positive"], ["NOT_SET", "Not set"], ["IN_TRIAGE", "In triage"],
    ["PROTECTED_BY_MITIGATING_CONTROL", "Protected by mitigating control"], ["CAN_NOT_FIX", "Cannot fix"],
    ["WORKAROUND_AVAILABLE", "Workaround available"], ["open", "Open"],
  ])("formats %s as %s", (value, label) => expect(enumLabel(value)).toBe(label));
});

describe("changedAnalysis", () => {
  it("maps only changed editable fields to the API names, plus the comment", () => {
    expect(changedAnalysis(DEFAULT_ANALYSIS, {
      ...DEFAULT_ANALYSIS, state: "NOT_AFFECTED", justification: "CODE_NOT_PRESENT", response: "UPDATE", details: "Vendor confirmed", suppressed: true,
    }, "Reviewed")).toEqual({
      analysisState: "NOT_AFFECTED", analysisJustification: "CODE_NOT_PRESENT", analysisResponse: "UPDATE",
      analysisDetails: "Vendor confirmed", suppressed: true, comment: "Reviewed",
    });
    expect(changedAnalysis(DEFAULT_ANALYSIS, { ...DEFAULT_ANALYSIS, state: "IN_TRIAGE" }, "")).toEqual({ analysisState: "IN_TRIAGE" });
  });

  it("emits explicit values for resets, clearing details and unsuppressing", () => {
    expect(changedAnalysis({ ...DEFAULT_ANALYSIS, justification: "CODE_NOT_PRESENT", details: "old", suppressed: true }, DEFAULT_ANALYSIS, ""))
      .toEqual({ analysisJustification: "NOT_SET", analysisDetails: "", suppressed: false });
  });

  it("omits unchanged fields and can send a comment by itself", () => {
    expect(changedAnalysis(DEFAULT_ANALYSIS, { ...DEFAULT_ANALYSIS, details: "" }, "")).toEqual({});
    expect(changedAnalysis(DEFAULT_ANALYSIS, DEFAULT_ANALYSIS, "Reviewed")).toEqual({ comment: "Reviewed" });
  });
});
