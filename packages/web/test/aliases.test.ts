import { describe, expect, it } from "vitest";
import { formatFindingAliases } from "../src/aliases";

describe("finding alias display", () => {
  it("displays up to three IDs and the number of remaining aliases", () => {
    expect(formatFindingAliases([])).toBe("");
    expect(formatFindingAliases(["CVE-1"])).toBe("CVE-1");
    expect(formatFindingAliases(["CVE-1", "CVE-2", "OSV-1"])).toBe("CVE-1, CVE-2, OSV-1");
    expect(formatFindingAliases(["CVE-1", "CVE-2", "OSV-1", "PYSEC-1", "PYSEC-2"])).toBe("CVE-1, CVE-2, OSV-1 +2");
  });
});
