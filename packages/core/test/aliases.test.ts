import { describe, expect, it } from "vitest";
import { canonicalOrder, groupAliases } from "../src/index.js";

describe("OSV alias grouping", () => {
  it("joins one-way links, shared aliases and chains, and keeps unrelated IDs separate", () => {
    const records = [
      { id: "PYSEC-2", aliases: ["CVE-1", "BIT-1", "BIT-1"] },
      { id: "GHSA-b", aliases: ["PYSEC-2", "GHSA-b"] },
      { id: "OSV-1", aliases: ["CVE-1"] },
      { id: "GHSA-a", aliases: ["OSV-1"] },
      { id: "GHSA-c", aliases: [] },
      { id: "PYSEC-1", aliases: ["CVE-99"] },
      { id: "OSV-2", aliases: [] },
    ];
    const expected = [
      {
        canonicalId: "GHSA-a", memberIds: ["GHSA-a", "GHSA-b", "PYSEC-2", "OSV-1"],
        aliases: ["BIT-1", "CVE-1", "GHSA-b", "OSV-1", "PYSEC-2"],
      },
      { canonicalId: "GHSA-c", memberIds: ["GHSA-c"], aliases: [] },
      { canonicalId: "PYSEC-1", memberIds: ["PYSEC-1"], aliases: ["CVE-99"] },
      { canonicalId: "OSV-2", memberIds: ["OSV-2"], aliases: [] },
    ];
    expect(groupAliases(records)).toEqual(expected);
    expect(groupAliases(records.toReversed().map(({ id, aliases }) => ({ id, aliases: aliases.toReversed() })))).toEqual(expected);
    expect(groupAliases([])).toEqual([]);
  });

  it("prefers GHSA, PYSEC, CVE, then other IDs, with lexicographic ties", () => {
    const preferred = ["GHSA-10", "GHSA-2", "PYSEC-1", "CVE-1", "BIT-1", "OSV-1"];
    expect(preferred.toReversed().sort(canonicalOrder)).toEqual(preferred);
    for (const [index, id] of preferred.entries()) {
      const records = preferred.slice(index).map((id) => ({ id, aliases: ["SHARED"] }));
      expect(groupAliases(records)).toMatchObject([{ canonicalId: id, memberIds: preferred.slice(index) }]);
    }
  });
});
