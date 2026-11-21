import { describe, expect, it } from "vitest";
import { cvssScoreVersion, cvssVectorLabel } from "../src/cvss";

describe("cvssScoreVersion", () => {
  it.each([
    [{ cvssV4Score: 7.9, cvssV3Score: 9.8 }, "v4"],
    [{ cvssV4Score: 0, cvssV3Score: 9.8 }, "v4"],
    [{ cvssV4Score: 7.9 }, "v4"],
    [{ cvssV3Score: 0 }, "v3"],
    [{}, undefined],
  ])("selects the marker for %j", (scores, expected) => {
    expect(cvssScoreVersion(scores)).toBe(expected);
  });
});

describe("cvssVectorLabel", () => {
  it.each([
    ["CVSS:4.0/AV:N", "CVSS v4.0"],
    ["CVSS:3.1/AV:N", "CVSS v3.1"],
    ["CVSS:3.0/AV:N", "CVSS v3.0"],
    ["AV:N/AC:L", "CVSS (version unknown)"],
  ])("labels the version of %s", (vector, expected) => {
    expect(cvssVectorLabel(vector)).toBe(expected);
  });
});
