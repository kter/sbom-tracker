import { describe, expect, it } from "vitest";
import { diffComponents, diffFindings } from "../src/index.js";

describe("diffFindings", () => {
  it("compares purl and vulnerability ID together and ignores duplicates", () => {
    const previousPurl = "pkg:npm/tool@1.0.0";
    const currentPurl = "pkg:npm/tool@2.0.0";
    const resolved = { purl: previousPurl, vulnId: "OSV-1" };
    const unchanged = { purl: previousPurl, vulnId: "OSV-2" };
    const added = { purl: currentPurl, vulnId: "OSV-1" };

    expect(diffFindings([resolved, resolved, unchanged], [added, { ...unchanged }, { ...added }])).toEqual({
      added: [added],
      resolved: [resolved],
      unchanged: [unchanged],
    });
  });
});

describe("diffComponents", () => {
  it("returns the added and removed purls once each", () => {
    const previous = "pkg:npm/tool@1.0.0";
    const current = "pkg:npm/tool@2.0.0";
    const common = "pkg:npm/common@1.0.0";

    expect(diffComponents([previous, previous, common], [current, common, current])).toEqual({
      added: [current],
      removed: [previous],
    });
  });
});
