import { describe, expect, it } from "vitest";
import { compareVersions } from "../src/versions.js";

describe("compareVersions", () => {
  it.each([
    ["1.2.9", "1.2.10"],
    ["1.9.0", "2.0.0"],
    ["1.0.0-1", "1.0.0-alpha"],
    ["1.0.0-alpha", "1.0.0-alpha.1"],
    ["1.0.0-alpha", "1.0.0-rc.1"],
    ["1.0.0-beta", "1.0.0-dev.1"],
    ["1.0.0-rc.2", "1.0.0-rc.10"],
    ["1.0.0-rc.1", "1.0.0"],
    ["1.0.0-post1", "1.0.0"],
    ["12.2.0.dev1", "12.2.0a1"],
    ["12.2.0a1", "12.2.0b2"],
    ["12.2.0b2", "12.2.0rc1"],
    ["12.2.0rc1", "12.2.0"],
    ["12.2.0", "12.2.0.post1"],
    ["12.2.0.post2", "12.2.0.post10"],
    ["12.2.0.post10", "12.2.1"],
    ["1.9007199254740992", "1.9007199254740993"],
  ])("orders %s before %s", (a, b) => {
    expect(compareVersions(a, b)).toBe(-1);
    expect(compareVersions(b, a)).toBe(1);
  });

  it.each([
    ["v1.2.0", "1.2"],
    ["1.2.0+build.9", "v1.2.0+build.1"],
    ["v1.2.0-rc.1+build.9", "1.2.0rc1"],
  ])("treats %s and %s as equivalent", (a, b) => {
    expect(compareVersions(a, b)).toBe(0);
  });

  it.each(["", "latest", "release+1", "main", "1!2.3", "1..2", "1.0rc1.dev1"])("cannot compare %j", (version) => {
    expect(compareVersions(version, "1.0")).toBeUndefined();
    expect(compareVersions("1.0", version)).toBeUndefined();
  });
});
