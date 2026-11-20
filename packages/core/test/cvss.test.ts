import { describe, expect, it } from "vitest";
import { cvss3BaseScore, cvssSeverity } from "../src/index.js";

const critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";

describe("cvss3BaseScore", () => {
  it.each([
    [critical, 9.8],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10],
    ["CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4],
    ["CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8],
    ["CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1],
    ["CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N", 0],
    ["CVSS:3.1/E:P/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N/MS:C/RL:W", 9.8],
  ])("scores %s as %s", (vector, score) => {
    expect(cvss3BaseScore(vector)).toBe(score);
  });

  it.each([
    "", critical.replace("3.1", "4.0"), critical.slice(0, -4), critical + "/AV:N",
    critical.replace("PR:N", "PR:X"), critical.replace("S:U", "S:X"), critical.replace("AV:N", "XX:N"),
    critical.replace("I:H", "I:H:H"), critical + "/", critical + "\n",
  ])("returns null for an invalid vector %j", (vector) => {
    expect(cvss3BaseScore(vector)).toBeNull();
  });
});

describe("cvssSeverity", () => {
  it.each([
    [0, "UNKNOWN"], [0.1, "LOW"], [3.9, "LOW"], [4, "MEDIUM"], [6.9, "MEDIUM"], [7, "HIGH"],
    [8.9, "HIGH"], [9, "CRITICAL"], [10, "CRITICAL"],
  ])("maps %s to %s", (score, level) => {
    expect(cvssSeverity(score)).toBe(level);
  });
});
