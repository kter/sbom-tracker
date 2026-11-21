import { describe, expect, it } from "vitest";
import { cvss4BaseScore } from "../src/index.js";
import fixture from "./fixtures/cvss4-vectors.json";

const vectors = fixture.vectors as [string, number][];
const base = vectors[0]![0];

describe("cvss4BaseScore", () => {
  it("matches all 1005 base scores in the fixture", () => {
    expect(vectors).toHaveLength(1005);
    const mismatches = vectors.flatMap(([vector, expected]) => {
      const actual = cvss4BaseScore(vector);
      return actual === expected ? [] : [{ vector, expected, actual }];
    });
    expect(mismatches).toEqual([]);
  });

  it("scores reordered base metrics the same way", () => {
    const [version, ...metrics] = base.split("/");
    expect(cvss4BaseScore([version, ...metrics.reverse()].join("/"))).toBe(10);
  });

  it("validates optional metrics and ignores them for base scoring", () => {
    for (const [vector, expected] of vectors.slice(0, 5)) {
      expect(cvss4BaseScore(`${vector}/E:U/CR:H/MAV:P/MSI:S/U:Red`), vector).toBe(expected);
    }
  });

  it.each([
    base.replace("/SA:H", ""),
    `${base}/AV:N`,
    base.replace("/SA:H", "/SA:S"),
    base.replace("CVSS:4.0", "CVSS:3.1"),
    `${base}/`,
    base.replace("/AV:N", "//AV:N"),
    `${base}/BAD:N`,
    `${base}/E:H`,
    `${base}/E:X/E:U`,
    `${base}/U:red`,
    `${base}/E:U:X`,
  ])("rejects %s", (vector) => {
    expect(cvss4BaseScore(vector)).toBeNull();
  });
});
